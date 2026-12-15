<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\TwoFactor;

use Datalogix\Guardian\Fortress;
use Datalogix\GuardianTwoFactor\Actions\PrepareTwoFactorSetup;
use Datalogix\GuardianTwoFactor\Enums\TwoFactorMethod;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\Totp;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TwoFactorUser;
use Datalogix\GuardianTwoFactor\Tests\Concerns\ReadsTheSetupContext;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Facades\DB;
use Symfony\Component\HttpKernel\Exception\HttpException;

use function Orchestra\Testbench\Pest\defineEnvironment;

uses(ReadsTheSetupContext::class);

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [Fortress::make()->basic()->plugin(TwoFactorPlugin::make())]);
});

test('the user is the authenticated one', function () {
    $user = $this->loginWithConfirmedPassword();

    expect($this->context()->user()->is($user))->toBeTrue();
});

test('there is no user for a guest', function () {
    expect($this->context()->user())->toBeNull();
    expect($this->context()->authorizedUser())->toBeNull();
});

test('an authorized user must be able to access the fortress', function () {
    $user = $this->createUser(['can_access' => false]);
    $this->actingAs($user);

    try {
        $this->context()->authorizedUser();
        $this->fail('A user who cannot access the fortress was authorized.');
    } catch (HttpException $exception) {
        expect($exception->getStatusCode())->toBe(403);
    }
});

test('requiring authentication ignores a user that is only pending', function () {
    expect($this->context()->authorizedUser(requireAuthenticated: true))->toBeNull();

    $user = $this->loginWithConfirmedPassword();

    expect($this->context()->authorizedUser(requireAuthenticated: true)->is($user))->toBeTrue();
});

test('the method follows the configuration', function () {
    expect($this->context()->method())->toBe(TwoFactorMethod::Totp);
});

test('the summary of a user without two-factor', function () {
    $user = $this->loginWithConfirmedPassword();

    expect($this->context()->summary($user))->toBe([
        'enabled' => false,
        'secretUnreadable' => false,
        'canDisable' => false,
        'canManageRecoveryCodes' => false,
        'recoveryCodesCount' => 0,
        'trustedDevices' => [],
    ]);
});

test('the summary of a user with two-factor counts the recovery codes', function () {
    $user = $this->loginWithConfirmedPassword();
    $this->enableTwoFactor($user);

    $summary = $this->context()->summary($user->fresh());

    expect($summary['enabled'])->toBeTrue();
    expect($summary['secretUnreadable'])->toBeFalse();
    expect($summary['canManageRecoveryCodes'])->toBeTrue();
    expect($summary['recoveryCodesCount'])->toBe(8);
    // Only their hashes are kept, so the summary has the count, not the codes.
    expect($summary)->not->toHaveKey('recoveryCodes');
});

test('the summary flags a secret that cannot be decrypted', function () {
    $user = $this->loginWithConfirmedPassword();
    $this->enableTwoFactor($user);

    DB::table('users')->where('id', $user->id)->update(['two_factor_secret' => 'not-encrypted-data']);
    $this->app->forgetInstance(TwoFactorUser::class);

    $summary = $this->context()->summary($user->fresh());

    expect($summary['enabled'])->toBeTrue();
    expect($summary['secretUnreadable'])->toBeTrue();
    expect($summary['recoveryCodesCount'])->toBe(0);
});

test('there is no pending setup until one is prepared', function () {
    $user = $this->loginWithConfirmedPassword();

    expect($this->context()->pendingSetup($user))->toBeNull();

    $setup = app(PrepareTwoFactorSetup::class)($user);
    $pending = $this->context()->pendingSetup($user);

    expect($pending['method'])->toBe(TwoFactorMethod::Totp);
    expect($pending['secret'])->toBe($setup['secret']);
    expect($pending['uri'])->toStartWith('otpauth://totp/');
    expect($pending['qrSvg'])->toContain('<svg');
});

test('two-factor can be disabled when the fortress does not require it', function () {
    $user = $this->loginWithConfirmedPassword();
    $this->enableTwoFactor($user);

    expect($this->context()->summary($user->fresh())['canDisable'])->toBeTrue();
});

test('a user that is not authenticatable can disable', function () {
    expect($this->context()->canDisable(new \stdClass))->toBeTrue();
});

test('a users table without the optional columns works with strict models', function () {
    $user = $this->createUser()->fresh();
    $user->setRawAttributes(array_diff_key($user->getAttributes(), ['email' => null]), true);
    Model::shouldBeStrict();

    try {
        expect($this->context()->phoneToFill($user))->toBe('');
        expect(app(Totp::class)->resolveAccountLabel($user))->toBe((string) $user->id);
    } finally {
        Model::shouldBeStrict(false);
    }
});

<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\Framework\Inertia;

use Closure;
use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\GuardianTwoFactor\Framework\Inertia\Controllers\TwoFactorSetupController;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TrustedDevices;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TwoFactorUser;
use Datalogix\GuardianTwoFactor\Tests\Concerns\LogsInForTheInertiaSetup;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Support\Facades\Crypt;
use Illuminate\Support\Facades\Hash;
use PragmaRX\Google2FA\Google2FA;

use function Orchestra\Testbench\Pest\defineEnvironment;

uses(LogsInForTheInertiaSetup::class);

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [Fortress::make()->inertia()->basic()->plugin(TwoFactorPlugin::make(rememberOnDevice: true))]);
});

function enableTwoFactor(): array
{
    test()->inertiaPost('/two-factor/setup/prepare');
    $secret = test()->inertiaGet('/two-factor/setup')->json('props.secret');

    test()->inertiaPost('/two-factor/setup/enable', ['code' => app(Google2FA::class)->getCurrentOtp($secret)]);

    return [$secret];
}

test('guests are redirected to login', function () {
    $this->inertiaGet('/two-factor/setup')->assertRedirect();
});

it('renders the disabled state', function () {
    $this->loginUser();

    $this->assertInertiaPage($this->inertiaGet('/two-factor/setup'), 'Guardian/TwoFactorSetup', [
        'authenticated' => true,
        'enabled' => false,
        'pending' => false,
        'secret' => null,
        'qrSvg' => null,
        'canDisable' => false,
        'recoveryCodes' => [],
        'trustedDevices' => [],
        'method' => 'totp',
        'endpoints.prepare' => url('/two-factor/setup/prepare'),
        'endpoints.enable' => url('/two-factor/setup/enable'),
        'endpoints.disable' => url('/two-factor/setup'),
        'endpoints.recovery-codes' => url('/two-factor/setup/recovery-codes'),
        'endpoints.continue' => url('/two-factor/setup/continue'),
    ]);
});

test('each trusted device comes with the URL that revokes it', function () {
    $user = $this->loginUser();
    enableTwoFactor();
    $issued = (new TrustedDevices)->issue(Guardian::getCurrentOrDefaultFortress(), $user->fresh(), 30);

    $devices = $this->inertiaGet('/two-factor/setup')->json('props.trustedDevices');

    expect($devices)->toHaveCount(1);
    expect($devices[0]['id'])->toBe($issued['id']);
    expect($devices[0]['revokeUrl'])->toBe(url("/two-factor/setup/trusted-devices/{$issued['id']}"));
});

test('prepare generates a pending secret shown on the next visit', function () {
    $this->loginUser();

    $this->inertiaPost('/two-factor/setup/prepare')->assertRedirect();

    $page = $this->inertiaGet('/two-factor/setup');

    $this->assertInertiaPage($page, 'Guardian/TwoFactorSetup', ['enabled' => false, 'pending' => true, 'method' => 'totp']);
    expect($page->json('props.secret'))->not->toBeEmpty();
    expect($page->json('props.uri'))->toStartWith('otpauth://totp/');
    expect($page->json('props.qrSvg'))->toContain('<svg');
});

test('enable activates two-factor and shows the recovery codes once', function () {
    $user = $this->loginUser();

    enableTwoFactor();

    expect(app(TwoFactorUser::class)
        ->hasTwoFactorEnabled($user->fresh(), Guardian::getCurrentOrDefaultFortress()))->toBeTrue();

    $page = $this->inertiaGet('/two-factor/setup');

    $this->assertInertiaPage($page, 'Guardian/TwoFactorSetup', [
        'enabled' => true,
        'secret' => null,
        'canManageRecoveryCodes' => true,
        'recoveryCodesCount' => 8,
        'awaitingContinueAfterSetup' => false,
    ]);
    expect($page->json('props.recoveryCodes'))->toHaveCount(8);
});

test('the recovery codes are kept encrypted in the session until shown', function () {
    $this->loginUser();
    enableTwoFactor();

    $flashed = session(TwoFactorSetupController::RECOVERY_CODES_FLASH);
    $codes = $this->inertiaGet('/two-factor/setup')->json('props.recoveryCodes');

    expect($flashed)->toBeString();
    expect($codes)->toHaveCount(8);
    expect($flashed)->not->toContain($codes[0]);
    expect(json_decode(Crypt::decryptString($flashed), true))->toBe($codes);
});

test('recovery codes that cannot be read from the session are not shown', function (Closure $flashed) {
    $this->loginUser();

    $page = $this->withSession([TwoFactorSetupController::RECOVERY_CODES_FLASH => $flashed()])->inertiaGet('/two-factor/setup');

    expect($page->json('props.recoveryCodes'))->toBe([]);
})->with([
    'in the clear' => [fn () => ['plain-code']],
    'not encrypted with the key' => [fn () => 'not-encrypted'],
    'not a list' => [fn () => Crypt::encryptString('"plain-code"')],
]);

test('enable rejects an invalid code', function () {
    $this->loginUser();

    $this->inertiaPost('/two-factor/setup/prepare');
    $this->inertiaPost('/two-factor/setup/enable', ['code' => '000000'])->assertSessionHasErrors();

    $this->assertInertiaPage($this->inertiaGet('/two-factor/setup'), 'Guardian/TwoFactorSetup', ['enabled' => false]);
});

test('enable validates the code format', function () {
    $this->loginUser();

    $this->inertiaPost('/two-factor/setup/enable', ['code' => 'abc'])->assertSessionHasErrors('code');
});

test('disable turns two-factor off', function () {
    $this->loginUser();
    enableTwoFactor();

    $this->inertiaDelete('/two-factor/setup')->assertRedirect();

    $this->assertInertiaPage($this->inertiaGet('/two-factor/setup'), 'Guardian/TwoFactorSetup', ['enabled' => false]);
});

test('regenerating recovery codes replaces them', function () {
    $this->loginUser();
    enableTwoFactor();
    $original = $this->inertiaGet('/two-factor/setup')->json('props.recoveryCodes');

    $this->inertiaPost('/two-factor/setup/recovery-codes')->assertRedirect();

    $regenerated = $this->inertiaGet('/two-factor/setup')->json('props.recoveryCodes');

    expect($regenerated)->toHaveCount(8);
    expect($regenerated)->not->toBe($original);
});

it('asks for the password again when the confirmation is stale', function () {
    $this->loginUser(confirmedPassword: false);

    $this->inertiaPost('/two-factor/setup/prepare')->assertRedirect(url('/confirm-password'));

    expect(session('url.intended'))->toBe(url('/two-factor/setup'));
});

test('revoking a trusted device goes back', function () {
    $this->loginUser();

    $this->from('/two-factor/setup')->inertiaDelete('/two-factor/setup/trusted-devices/999')->assertRedirect('/two-factor/setup');
    $this->from('/two-factor/setup')->inertiaDelete('/two-factor/setup/trusted-devices')->assertRedirect('/two-factor/setup');
});

test('the trusted device ID must be numeric', function () {
    $this->loginUser();

    $this->inertiaDelete('/two-factor/setup/trusted-devices/not-a-number')->assertNotFound();
});

test('a session logged out elsewhere cannot use the endpoints', function () {
    $user = $this->loginUser();
    $this->inertiaGet('/two-factor/setup')->assertOk();

    // The password changed elsewhere: the session keeps the hash of the old one.
    $user->forceFill(['password' => Hash::make('changed-elsewhere')])->save();

    $this->inertiaDelete('/two-factor/setup/trusted-devices')->assertRedirect(url('/login'));
    $this->assertGuest();
});

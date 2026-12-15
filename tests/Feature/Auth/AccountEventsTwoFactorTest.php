<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\Auth;

use Datalogix\Guardian\Actions\Login;
use Datalogix\Guardian\Events\AccountEventRecorded;
use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\GuardianTwoFactor\Actions\ConfirmTwoFactorChallenge;
use Datalogix\GuardianTwoFactor\Actions\EnableTwoFactor;
use Datalogix\GuardianTwoFactor\Actions\PrepareTwoFactorSetup;
use Datalogix\GuardianTwoFactor\Exceptions\TwoFactorChallengeException;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TrustedDevices;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Notification;
use PragmaRX\Google2FA\Google2FA;

use function Orchestra\Testbench\Pest\defineEnvironment;

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [Fortress::make()->basic()->plugin(TwoFactorPlugin::make(rememberOnDevice: true))]);
});

beforeEach(function () {
    // @var list<AccountEventRecorded>
    $this->occurred = [];
    Notification::fake();
    Event::listen(AccountEventRecorded::class, function (AccountEventRecorded $event) {
        $this->occurred[] = $event;
    });
});

function types(): array
{
    return array_map(fn (AccountEventRecorded $event) => $event->type->value, test()->occurred);
}

function withTwoFactor(): array
{
    $user = test()->createUser(['password' => Hash::make('secret123')]);
    test()->actingAs($user);
    Guardian::markPasswordConfirmed();

    $setup = app(PrepareTwoFactorSetup::class)($user);
    app(EnableTwoFactor::class)($user, ['code' => app(Google2FA::class)->getCurrentOtp($setup['secret'])]);

    app('auth')->guard()->logout();
    session()->flush();
    test()->occurred = [];

    return [$user->fresh(), $setup['secret']];
}

test('a wrong code is recorded and the log in says its second step', function () {
    [$user, $secret] = withTwoFactor();
    app(Login::class)(['identifier' => $user->email, 'password' => 'secret123']);

    try {
        app(ConfirmTwoFactorChallenge::class)(['code' => '000000']);
    } catch (TwoFactorChallengeException) {
    }

    app(ConfirmTwoFactorChallenge::class)(['code' => $this->nextOtp($secret)]);

    expect(types())->toBe(['two_factor_challenge_failed', 'logged_in']);
    expect(end($this->occurred)->details)->toBe(['method' => 'password', 'two_factor' => 'totp']);
});

test('revoking a trusted device is recorded', function () {
    $user = $this->createUser();
    $device = app(TrustedDevices::class)->issue(Guardian::getCurrentOrDefaultFortress(), $user);

    TwoFactorPlugin::get()->revokeTrustedTwoFactorDevice($user, $device['id']);

    expect(types())->toBe(['two_factor_trusted_device_revoked']);
    expect($this->occurred[0]->details)->toBe([]);
});

test('revoking all the trusted devices is recorded', function () {
    $user = $this->createUser();
    app(TrustedDevices::class)->issue(Guardian::getCurrentOrDefaultFortress(), $user);
    app(TrustedDevices::class)->issue(Guardian::getCurrentOrDefaultFortress(), $user);

    TwoFactorPlugin::get()->revokeAllTrustedTwoFactorDevices($user);

    expect(types())->toBe(['all_two_factor_trusted_devices_revoked']);
    expect($this->occurred[0]->user->getKey())->toBe($user->getKey());
    expect($this->occurred[0]->fortress)->toBe(Guardian::getCurrentOrDefaultFortress());
    expect($this->occurred[0]->details)->toBe(['count' => 2]);
});

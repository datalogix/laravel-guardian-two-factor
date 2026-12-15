<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\Concerns;

use Datalogix\Guardian\Actions\Login;
use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\GuardianTwoFactor\Actions\EnableTwoFactor;
use Datalogix\GuardianTwoFactor\Actions\PrepareTwoFactorSetup;
use Datalogix\GuardianTwoFactor\Enums\TwoFactorMethod;
use Datalogix\GuardianTwoFactor\Notifications\TwoFactorCodeNotification;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Notification;

use function Orchestra\Testbench\Pest\defineEnvironment;

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [Fortress::make()->basic()->plugin(TwoFactorPlugin::make(method: TwoFactorMethod::Email))]);
});

function enableTwoFactorAndLogin(): array
{
    $user = test()->createUser(['password' => Hash::make('secret123')]);
    test()->actingAs($user);
    Guardian::markPasswordConfirmed();
    $setup = app(PrepareTwoFactorSetup::class)($user, TwoFactorMethod::Email);
    $code = test()->lastDeliveredCode();
    app(EnableTwoFactor::class)($user, ['code' => $code]);
    app('auth')->guard()->logout();
    session()->flush();

    Notification::fake();
    app(Login::class)(['identifier' => $user->email, 'password' => 'secret123'], remember: true);

    return [$user->fresh(), $setup['secret']];
}

test('challenge session getters reflect the pending challenge', function () {
    [$user] = enableTwoFactorAndLogin();

    expect(TwoFactorPlugin::get()->getTwoFactorChallengeSession())->toBeArray();
    expect(TwoFactorPlugin::get()->getTwoFactorChallengeRemember())->toBeTrue();
    expect(TwoFactorPlugin::get()->getPendingTwoFactorChallengeMethod())->toBe(TwoFactorMethod::Email);
    expect(TwoFactorPlugin::get()->getPendingTwoFactorChallengeUser()->is($user))->toBeTrue();
});

test('resend returns false without a pending challenge', function () {
    expect(TwoFactorPlugin::get()->resendPendingTwoFactorChallengeCode())->toBeFalse();
});

test('resend dispatches a new code for a pending email challenge', function () {
    Notification::fake();

    enableTwoFactorAndLogin();

    expect(TwoFactorPlugin::get()->resendPendingTwoFactorChallengeCode())->toBeTrue();

    Notification::assertSentOnDemand(TwoFactorCodeNotification::class);
});

test('pending setup session getters', function () {
    $user = $this->createUser();

    TwoFactorPlugin::get()->startPendingTwoFactorSetup($user, remember: true, method: TwoFactorMethod::Email);

    expect(TwoFactorPlugin::get()->getPendingTwoFactorSetupSession())->toBeArray();
    expect(TwoFactorPlugin::get()->hasPendingTwoFactorSetup())->toBeTrue();
    expect(TwoFactorPlugin::get()->getPendingTwoFactorSetupUser()->is($user))->toBeTrue();
    expect(TwoFactorPlugin::get()->getPendingTwoFactorSetupRemember())->toBeTrue();
    expect(TwoFactorPlugin::get()->getPendingTwoFactorSetupMethod())->toBe(TwoFactorMethod::Email);
});

test('complete pending two-factor setup login returns null without a pending user', function () {
    expect(TwoFactorPlugin::get()->completePendingTwoFactorSetupLogin())->toBeNull();
});

test('complete pending two-factor setup login waits for the setup to be finished', function () {
    $user = $this->createUser(['password' => Hash::make('secret123')]);
    TwoFactorPlugin::get()->configure(requireSetupOnLogin: true);
    app(Login::class)(['identifier' => $user->email, 'password' => 'secret123']);

    expect(TwoFactorPlugin::get()->hasFinishedPendingTwoFactorSetup())->toBeFalse();
    expect(TwoFactorPlugin::get()->completePendingTwoFactorSetupLogin())->toBeNull();
    expect(TwoFactorPlugin::get()->hasPendingTwoFactorSetup())->toBeTrue();
    expect(Guardian::isAuthenticated())->toBeFalse();
});

test('complete pending two-factor setup login finalizes authentication', function () {
    $user = $this->createUser(['password' => Hash::make('secret123')]);
    TwoFactorPlugin::get()->configure(requireSetupOnLogin: true);
    app(Login::class)(['identifier' => $user->email, 'password' => 'secret123']);
    TwoFactorPlugin::get()->finishPendingTwoFactorSetup();

    expect(TwoFactorPlugin::get()->completePendingTwoFactorSetupLogin()->isAuthenticated())->toBeTrue();
    expect(Guardian::isAuthenticated())->toBeTrue();
    expect(Guardian::user()->is($user))->toBeTrue();
});

test('complete pending two-factor setup login forgets a setup no log in waits on', function () {
    TwoFactorPlugin::get()->startPendingTwoFactorSetup($this->createUser());
    TwoFactorPlugin::get()->finishPendingTwoFactorSetup();

    expect(TwoFactorPlugin::get()->completePendingTwoFactorSetupLogin())->toBeNull();
    expect(TwoFactorPlugin::get()->hasPendingTwoFactorSetup())->toBeFalse();
    expect(Guardian::isAuthenticated())->toBeFalse();
});

<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\Actions;

use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\GuardianTwoFactor\Actions\DisableTwoFactor;
use Datalogix\GuardianTwoFactor\Actions\EnableTwoFactor;
use Datalogix\GuardianTwoFactor\Actions\PrepareTwoFactorSetup;
use Datalogix\GuardianTwoFactor\Actions\RegenerateTwoFactorRecoveryCodes;
use Datalogix\GuardianTwoFactor\Enums\TwoFactorMethod;
use Datalogix\GuardianTwoFactor\Exceptions\TwoFactorChallengeException;
use Datalogix\GuardianTwoFactor\Exceptions\TwoFactorSetupException;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Auth\Events\Lockout;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Notification;
use Illuminate\Support\Facades\RateLimiter;
use Illuminate\Validation\ValidationException;

use function Orchestra\Testbench\Pest\defineEnvironment;

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [Fortress::make()->product()->default()->plugin(TwoFactorPlugin::make(method: TwoFactorMethod::Email))]);
});

function loginWithConfirmedPassword()
{
    $user = test()->createUser();
    test()->actingAs($user);
    Guardian::markPasswordConfirmed();

    return $user;
}

function reachTheLimit(): void
{
    Event::fake([Lockout::class]);

    // Every attempt finds the limit already reached.
    RateLimiter::shouldReceive('hit')->andReturn(PHP_INT_MAX);
    RateLimiter::shouldReceive('availableIn')->andReturn(42);
}

function assertLockedOut(string $exception, callable $action): void
{
    try {
        $action();
        test()->fail('The action ran past its limit.');
    } catch (ValidationException $thrown) {
        test()->assertInstanceOf($exception, $thrown);
        test()->assertSame($exception::rateLimited(42)->errors(), $thrown->errors());
        Event::assertDispatched(Lockout::class);
    }
}

test('prepare two-factor setup', function () {
    $user = loginWithConfirmedPassword();
    reachTheLimit();

    assertLockedOut(TwoFactorSetupException::class, fn () => app(PrepareTwoFactorSetup::class)($user));
});

test('enable two-factor', function () {
    $user = loginWithConfirmedPassword();
    reachTheLimit();

    assertLockedOut(TwoFactorSetupException::class, fn () => app(EnableTwoFactor::class)($user, ['code' => '123456']));
});

test('disable two-factor', function () {
    $user = loginWithConfirmedPassword();
    reachTheLimit();

    assertLockedOut(TwoFactorSetupException::class, fn () => app(DisableTwoFactor::class)($user));
});

test('regenerate two-factor recovery codes', function () {
    $user = loginWithConfirmedPassword();
    reachTheLimit();

    assertLockedOut(TwoFactorSetupException::class, fn () => app(RegenerateTwoFactorRecoveryCodes::class)($user));
});

test('resend two-factor challenge code', function () {
    Notification::fake();

    $user = loginWithConfirmedPassword();
    $setup = app(PrepareTwoFactorSetup::class)($user, TwoFactorMethod::Email);
    app(EnableTwoFactor::class)($user, ['code' => $this->lastDeliveredCode()]);
    $this->app['auth']->guard()->logout();
    TwoFactorPlugin::get()->startTwoFactorChallenge($user->fresh());

    reachTheLimit();

    assertLockedOut(TwoFactorChallengeException::class, fn () => TwoFactorPlugin::get()->resendPendingTwoFactorChallengeCode());
});

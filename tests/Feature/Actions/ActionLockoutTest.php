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
use Datalogix\GuardianTwoFactor\Tests\TestCase;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Auth\Events\Lockout;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Notification;
use Illuminate\Support\Facades\RateLimiter;
use Illuminate\Validation\ValidationException;

class ActionLockoutTest extends TestCase
{
    protected function fortresses(): array
    {
        return [Fortress::make()->product()->default()->plugin(TwoFactorPlugin::make(method: TwoFactorMethod::Email))];
    }

    protected function signInWithConfirmedPassword()
    {
        $user = $this->createUser();
        $this->actingAs($user);
        Guardian::markPasswordConfirmed();

        return $user;
    }

    protected function reachTheLimit(): void
    {
        Event::fake([Lockout::class]);

        // Every attempt finds the limit already reached.
        RateLimiter::shouldReceive('hit')->andReturn(PHP_INT_MAX);
        RateLimiter::shouldReceive('availableIn')->andReturn(42);
    }

    protected function assertLockedOut(string $exception, callable $action): void
    {
        try {
            $action();
            $this->fail('The action ran past its limit.');
        } catch (ValidationException $thrown) {
            $this->assertInstanceOf($exception, $thrown);
            $this->assertSame($exception::rateLimited(42)->errors(), $thrown->errors());
            Event::assertDispatched(Lockout::class);
        }
    }

    public function test_prepare_two_factor_setup(): void
    {
        $user = $this->signInWithConfirmedPassword();
        $this->reachTheLimit();

        $this->assertLockedOut(TwoFactorSetupException::class, fn () => app(PrepareTwoFactorSetup::class)($user));
    }

    public function test_enable_two_factor(): void
    {
        $user = $this->signInWithConfirmedPassword();
        $this->reachTheLimit();

        $this->assertLockedOut(TwoFactorSetupException::class, fn () => app(EnableTwoFactor::class)($user, ['code' => '123456']));
    }

    public function test_disable_two_factor(): void
    {
        $user = $this->signInWithConfirmedPassword();
        $this->reachTheLimit();

        $this->assertLockedOut(TwoFactorSetupException::class, fn () => app(DisableTwoFactor::class)($user));
    }

    public function test_regenerate_two_factor_recovery_codes(): void
    {
        $user = $this->signInWithConfirmedPassword();
        $this->reachTheLimit();

        $this->assertLockedOut(TwoFactorSetupException::class, fn () => app(RegenerateTwoFactorRecoveryCodes::class)($user));
    }

    public function test_resend_two_factor_challenge_code(): void
    {
        Notification::fake();

        $user = $this->signInWithConfirmedPassword();
        $setup = app(PrepareTwoFactorSetup::class)($user, TwoFactorMethod::Email);
        app(EnableTwoFactor::class)($user, ['code' => $this->lastDeliveredCode()]);
        $this->app['auth']->guard()->logout();
        TwoFactorPlugin::get()->startTwoFactorChallenge($user->fresh());

        $this->reachTheLimit();

        $this->assertLockedOut(TwoFactorChallengeException::class, fn () => TwoFactorPlugin::get()->resendPendingTwoFactorChallengeCode());
    }
}

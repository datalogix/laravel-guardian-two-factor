<?php

namespace Datalogix\GuardianTwoFactor\Tests\Concerns;

use Datalogix\Guardian\Actions\Login;
use Datalogix\Guardian\Contracts\SecurityEventType;
use Datalogix\Guardian\Events\AccountEventRecorded;
use Datalogix\Guardian\Guardian;
use Datalogix\Guardian\Testing\Fixtures\User;
use Datalogix\GuardianTwoFactor\Actions\ConfirmTwoFactorChallenge;
use Datalogix\GuardianTwoFactor\Actions\EnableTwoFactor;
use Datalogix\GuardianTwoFactor\Actions\PrepareTwoFactorSetup;
use Datalogix\GuardianTwoFactor\Exceptions\TwoFactorChallengeException;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Hash;
use PragmaRX\Google2FA\Google2FA;

/**
 * For the tests of the security events of the two-factor challenge.
 */
trait FailsTwoFactorChallenges
{
    /**
     * @return array{0: User, 1: array<int, string>}
     */
    protected function createUserWithTwoFactor(): array
    {
        $user = $this->createUser(['password' => Hash::make('secret123')]);

        $this->actingAs($user);
        Guardian::markPasswordConfirmed();

        $setup = app(PrepareTwoFactorSetup::class)($user);
        $recoveryCodes = app(EnableTwoFactor::class)($user, ['code' => app(Google2FA::class)->getCurrentOtp($setup['secret'])]);

        return [$user->fresh(), $recoveryCodes];
    }

    protected function loginPendingChallenge(User $user): void
    {
        $this->app['auth']->guard()->logout();
        session()->flush();

        app(Login::class)(['identifier' => $user->email, 'password' => 'secret123']);
    }

    protected function failChallenge(int $times): void
    {
        for ($i = 0; $i < $times; $i++) {
            try {
                app(ConfirmTwoFactorChallenge::class)(['code' => '000000']);
            } catch (TwoFactorChallengeException) {
                // expected
            }
        }
    }

    protected function assertNotRecorded(SecurityEventType $securityEvent): void
    {
        Event::assertNotDispatched(AccountEventRecorded::class, fn (AccountEventRecorded $event) => $event->type === $securityEvent);
    }
}

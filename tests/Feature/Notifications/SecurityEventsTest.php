<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\Notifications;

use Datalogix\Guardian\Actions\Login;
use Datalogix\Guardian\Contracts\SecurityEventType;
use Datalogix\Guardian\Events\AccountEventRecorded;
use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\GuardianPluginKit\Testing\Attributes\WithFortresses;
use Datalogix\GuardianPluginKit\Testing\Fixtures\User;
use Datalogix\GuardianTwoFactor\Actions\ConfirmTwoFactorChallenge;
use Datalogix\GuardianTwoFactor\Actions\DisableTwoFactor;
use Datalogix\GuardianTwoFactor\Actions\EnableTwoFactor;
use Datalogix\GuardianTwoFactor\Actions\PrepareTwoFactorSetup;
use Datalogix\GuardianTwoFactor\Actions\RegenerateTwoFactorRecoveryCodes;
use Datalogix\GuardianTwoFactor\Enums\TwoFactorAccountEvent;
use Datalogix\GuardianTwoFactor\Exceptions\TwoFactorChallengeException;
use Datalogix\GuardianTwoFactor\Tests\TestCase;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Hash;
use PragmaRX\Google2FA\Google2FA;

class SecurityEventsTest extends TestCase
{
    protected function fortresses(): array
    {
        return [Fortress::make()->basic()->plugin(TwoFactorPlugin::make(challengeMaxAttempts: false, failuresAlert: 3))];
    }

    protected function withoutFailuresAlert(): array
    {
        return [Fortress::make()->basic()->plugin(TwoFactorPlugin::make(challengeMaxAttempts: false, failuresAlert: false))];
    }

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

    protected function signInPendingChallenge(User $user): void
    {
        $this->app['auth']->guard()->logout();
        session()->flush();

        app(Login::class)(['login' => $user->email, 'password' => 'secret123']);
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

    protected function assertRecorded(User $user, SecurityEventType $securityEvent, int $times = 1, ?array $details = null): void
    {
        $this->assertCount($times, Event::dispatched(AccountEventRecorded::class, fn (AccountEventRecorded $event) => $event->event === $securityEvent));
        Event::assertDispatched(AccountEventRecorded::class, fn (AccountEventRecorded $event) => $event->user->is($user)
            && $event->event === $securityEvent
            && $event->mailTo === null
            && ($details === null || array_intersect_key($event->details, $details) === $details));
    }

    protected function assertNotRecorded(SecurityEventType $securityEvent): void
    {
        Event::assertNotDispatched(AccountEventRecorded::class, fn (AccountEventRecorded $event) => $event->event === $securityEvent);
    }

    public function test_enabling_two_factor_records_a_security_event(): void
    {
        Event::fake([AccountEventRecorded::class]);

        [$user] = $this->createUserWithTwoFactor();

        $this->assertRecorded($user, TwoFactorAccountEvent::TwoFactorEnabled);
    }

    public function test_disabling_two_factor_records_a_security_event(): void
    {
        [$user] = $this->createUserWithTwoFactor();
        Event::fake([AccountEventRecorded::class]);

        app(DisableTwoFactor::class)($user);

        $this->assertRecorded($user, TwoFactorAccountEvent::TwoFactorDisabled);
    }

    public function test_regenerating_the_recovery_codes_records_a_security_event(): void
    {
        [$user] = $this->createUserWithTwoFactor();
        Event::fake([AccountEventRecorded::class]);

        app(RegenerateTwoFactorRecoveryCodes::class)($user);

        $this->assertRecorded($user, TwoFactorAccountEvent::RecoveryCodesRegenerated);
    }

    public function test_using_a_recovery_code_records_a_security_event_with_the_codes_left(): void
    {
        [$user, $recoveryCodes] = $this->createUserWithTwoFactor();
        $this->signInPendingChallenge($user);
        Event::fake([AccountEventRecorded::class]);

        app(ConfirmTwoFactorChallenge::class)(['code' => $recoveryCodes[0]]);

        $this->assertRecorded($user, TwoFactorAccountEvent::RecoveryCodeUsed, details: ['count' => count($recoveryCodes) - 1]);
    }

    public function test_failed_two_factor_verifications_record_a_security_event_once_they_reach_the_threshold(): void
    {
        [$user] = $this->createUserWithTwoFactor();
        $this->signInPendingChallenge($user);
        Event::fake([AccountEventRecorded::class]);

        $this->failChallenge(2);
        $this->assertNotRecorded(TwoFactorAccountEvent::TwoFactorFailures);

        $this->failChallenge(4);
        $this->assertRecorded($user, TwoFactorAccountEvent::TwoFactorFailures, details: ['count' => 3]);
    }

    #[WithFortresses('withoutFailuresAlert')]
    public function test_failures_left_uncounted_record_no_security_event(): void
    {
        [$user] = $this->createUserWithTwoFactor();
        $this->signInPendingChallenge($user);
        Event::fake([AccountEventRecorded::class]);

        $this->failChallenge(10);

        $this->assertFalse(TwoFactorPlugin::get()->getFailuresAlertThreshold());
        $this->assertNotRecorded(TwoFactorAccountEvent::TwoFactorFailures);
    }

    public function test_the_security_events_are_on_by_default_and_the_failures_counted_from_five(): void
    {
        foreach (TwoFactorAccountEvent::cases() as $event) {
            $this->assertSame($event->isSecurityEvent(), $event->isSentByDefault(), $event->value);
        }

        $this->assertSame(5, TwoFactorPlugin::for(Fortress::make()->plugin(TwoFactorPlugin::make()))->getFailuresAlertThreshold());
    }

    public function test_the_security_event_explains_itself_and_is_undone_by_resetting_the_password(): void
    {
        $event = TwoFactorAccountEvent::RecoveryCodeUsed;

        $this->assertSame('A recovery code was used to sign in', $event->label());
        $this->assertContains('Recovery codes left: 4.', $event->lines(['count' => 4]));
        $this->assertFalse($event->isCausedByTheApplication());
        $this->assertTrue($event->isUndoneByResettingThePassword());
    }

    public function test_running_out_of_recovery_codes_links_to_new_ones(): void
    {
        $fortress = Guardian::getCurrentOrDefaultFortress();

        $action = TwoFactorAccountEvent::RecoveryCodeUsed->action(['count' => 2], $fortress);

        $this->assertContains("Generate new ones, so you don't lose access to your account.", TwoFactorAccountEvent::RecoveryCodeUsed->lines(['count' => 2]));
        $this->assertNotNull(TwoFactorPlugin::for($fortress)->twoFactorSetupUrl());
        $this->assertSame(['label' => 'Generate new recovery codes', 'url' => TwoFactorPlugin::for($fortress)->twoFactorSetupUrl()], $action);
    }

    public function test_enough_recovery_codes_keep_the_link_to_the_recovery(): void
    {
        $event = TwoFactorAccountEvent::RecoveryCodeUsed;

        $this->assertNull($event->action(['count' => 3], Guardian::getCurrentOrDefaultFortress()));
        $this->assertNotContains("Generate new ones, so you don't lose access to your account.", $event->lines(['count' => 3]));
    }

    public function test_every_security_event_explains_itself(): void
    {
        $fortress = Guardian::getCurrentOrDefaultFortress();

        foreach (TwoFactorAccountEvent::cases() as $event) {
            $this->assertNotEmpty($event->label(), $event->value);
            $this->assertSame($event->isSecurityEvent(), $event->lines(['count' => 3]) !== [], $event->value);
            $this->assertNull($event->action(['count' => 3], $fortress), $event->value);
        }
    }
}

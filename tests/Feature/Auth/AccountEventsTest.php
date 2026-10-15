<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\Auth;

use Datalogix\Guardian\Enums\AccountEvent;
use Datalogix\Guardian\Events\AccountEventRecorded;
use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\GuardianTwoFactor\Enums\TwoFactorAccountEvent;
use Datalogix\GuardianTwoFactor\Tests\TestCase;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Support\Facades\Event;

class AccountEventsTest extends TestCase
{
    protected function fortresses(): array
    {
        return [Fortress::make()->basic()->passwordUpdate()->plugin(TwoFactorPlugin::make())];
    }

    public function test_a_security_event_is_recorded_once_for_its_user(): void
    {
        Event::fake([AccountEventRecorded::class]);
        $user = $this->createUser();
        $other = $this->createUser();
        $fortress = Guardian::getCurrentOrDefaultFortress();

        $fortress->recordAccountEvent($user, TwoFactorAccountEvent::TwoFactorEnabled);
        $fortress->recordAccountEvent($user, AccountEvent::PasswordChanged);
        $fortress->recordAccountEvent($other, TwoFactorAccountEvent::TwoFactorDisabled);

        Event::assertDispatchedTimes(AccountEventRecorded::class, 3);

        Event::assertDispatched(AccountEventRecorded::class, fn (AccountEventRecorded $event) => $event->event === TwoFactorAccountEvent::TwoFactorEnabled
            && $event->user->is($user) && $event->fortress === $fortress && $event->details === []);
        Event::assertDispatched(AccountEventRecorded::class, fn (AccountEventRecorded $event) => $event->event === AccountEvent::PasswordChanged && $event->user->is($user));
        Event::assertDispatched(AccountEventRecorded::class, fn (AccountEventRecorded $event) => $event->event === TwoFactorAccountEvent::TwoFactorDisabled && $event->user->is($other));
    }

    public function test_the_events_describe_themselves(): void
    {
        $this->assertSame(__('Two-factor authentication was enabled'), TwoFactorAccountEvent::TwoFactorEnabled->describe());
        $this->assertSame(__('Failed two-factor verification'), TwoFactorAccountEvent::TwoFactorChallengeFailed->describe());
        $this->assertSame(__('Trusted devices were revoked'), TwoFactorAccountEvent::TrustedDevicesRevoked->describe());
        $this->assertSame(__('A recovery code was used to sign in'), TwoFactorAccountEvent::RecoveryCodeUsed->describe());
    }

    public function test_only_a_failed_verification_is_a_failure_and_every_event_but_the_failures_is_recommended(): void
    {
        foreach (TwoFactorAccountEvent::cases() as $event) {
            $this->assertSame($event === TwoFactorAccountEvent::TwoFactorChallengeFailed, $event->isFailure());
            $this->assertSame($event !== TwoFactorAccountEvent::TwoFactorFailures, $event->isKeptByDefault());
        }
    }
}

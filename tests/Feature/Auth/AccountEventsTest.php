<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\Auth;

use Datalogix\Guardian\Enums\AccountEvent;
use Datalogix\Guardian\Events\AccountEventRecorded;
use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\GuardianTwoFactor\Enums\TwoFactorAccountEvent;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Support\Facades\Event;

use function Orchestra\Testbench\Pest\defineEnvironment;

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [Fortress::make()->basic()->plugin(TwoFactorPlugin::make())]);
});

test('a security event is recorded once for its user', function () {
    Event::fake([AccountEventRecorded::class]);
    $user = $this->createUser();
    $other = $this->createUser();
    $fortress = Guardian::getCurrentOrDefaultFortress();

    $fortress->recordAccountEvent($user, TwoFactorAccountEvent::TwoFactorEnabled);
    $fortress->recordAccountEvent($user, AccountEvent::PasswordChanged);
    $fortress->recordAccountEvent($other, TwoFactorAccountEvent::TwoFactorDisabled);

    Event::assertDispatchedTimes(AccountEventRecorded::class, 3);

    Event::assertDispatched(AccountEventRecorded::class, fn (AccountEventRecorded $event) => $event->type === TwoFactorAccountEvent::TwoFactorEnabled
        && $event->user->is($user) && $event->fortress === $fortress && $event->details === []);
    Event::assertDispatched(AccountEventRecorded::class, fn (AccountEventRecorded $event) => $event->type === AccountEvent::PasswordChanged && $event->user->is($user));
    Event::assertDispatched(AccountEventRecorded::class, fn (AccountEventRecorded $event) => $event->type === TwoFactorAccountEvent::TwoFactorDisabled && $event->user->is($other));
});

test('the events describe themselves', function () {
    expect(TwoFactorAccountEvent::TwoFactorEnabled->describe())->toBe(__('Two-factor authentication was enabled'));
    expect(TwoFactorAccountEvent::TwoFactorChallengeFailed->describe())->toBe(__('Failed two-factor verification'));
    expect(TwoFactorAccountEvent::TwoFactorTrustedDeviceRevoked->describe())->toBe(__('A trusted device was revoked'));
    expect(TwoFactorAccountEvent::AllTwoFactorTrustedDevicesRevoked->describe())->toBe(__('Trusted devices were revoked'));
    expect(TwoFactorAccountEvent::TwoFactorRecoveryCodeUsed->describe())->toBe(__('A recovery code was used to log in'));
});

test('only a failed verification is a failure and every event but the failures is recommended', function () {
    foreach (TwoFactorAccountEvent::cases() as $event) {
        expect($event->isFailure())->toBe($event === TwoFactorAccountEvent::TwoFactorChallengeFailed);
        expect($event->isKeptByDefault())->toBe($event !== TwoFactorAccountEvent::TwoFactorFailures);
    }
});

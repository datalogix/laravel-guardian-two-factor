<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\Notifications;

use Datalogix\Guardian\Contracts\SecurityEventType;
use Datalogix\Guardian\Events\AccountEventRecorded;
use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\Guardian\Testing\Fixtures\User;
use Datalogix\GuardianTwoFactor\Actions\ConfirmTwoFactorChallenge;
use Datalogix\GuardianTwoFactor\Actions\DisableTwoFactor;
use Datalogix\GuardianTwoFactor\Actions\RegenerateTwoFactorRecoveryCodes;
use Datalogix\GuardianTwoFactor\Enums\TwoFactorAccountEvent;
use Datalogix\GuardianTwoFactor\Tests\Concerns\FailsTwoFactorChallenges;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Support\Facades\Event;

use function Orchestra\Testbench\Pest\defineEnvironment;

uses(FailsTwoFactorChallenges::class);

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [Fortress::make()->basic()->plugin(TwoFactorPlugin::make(twoFactorChallengeMaxAttempts: false, failuresAlert: 3))]);
});

function assertRecorded(User $user, SecurityEventType $securityEvent, int $times = 1, ?array $details = null): void
{
    test()->assertCount($times, Event::dispatched(AccountEventRecorded::class, fn (AccountEventRecorded $event) => $event->type === $securityEvent));
    Event::assertDispatched(AccountEventRecorded::class, fn (AccountEventRecorded $event) => $event->user->is($user)
        && $event->type === $securityEvent
        && $event->mailTo === null
        && ($details === null || array_intersect_key($event->details, $details) === $details));
}

test('enabling two-factor records a security event', function () {
    Event::fake([AccountEventRecorded::class]);

    [$user] = $this->createUserWithTwoFactor();

    assertRecorded($user, TwoFactorAccountEvent::TwoFactorEnabled);
});

test('disabling two-factor records a security event', function () {
    [$user] = $this->createUserWithTwoFactor();
    Event::fake([AccountEventRecorded::class]);

    app(DisableTwoFactor::class)($user);

    assertRecorded($user, TwoFactorAccountEvent::TwoFactorDisabled);
});

test('regenerating the recovery codes records a security event', function () {
    [$user] = $this->createUserWithTwoFactor();
    Event::fake([AccountEventRecorded::class]);

    app(RegenerateTwoFactorRecoveryCodes::class)($user);

    assertRecorded($user, TwoFactorAccountEvent::TwoFactorRecoveryCodesRegenerated);
});

test('using a recovery code records a security event with the codes left', function () {
    [$user, $recoveryCodes] = $this->createUserWithTwoFactor();
    $this->loginPendingChallenge($user);
    Event::fake([AccountEventRecorded::class]);

    app(ConfirmTwoFactorChallenge::class)(['code' => $recoveryCodes[0]]);

    assertRecorded($user, TwoFactorAccountEvent::TwoFactorRecoveryCodeUsed, details: ['count' => count($recoveryCodes) - 1]);
});

test('failed two-factor verifications record a security event once they reach the threshold', function () {
    [$user] = $this->createUserWithTwoFactor();
    $this->loginPendingChallenge($user);
    Event::fake([AccountEventRecorded::class]);

    $this->failChallenge(2);
    $this->assertNotRecorded(TwoFactorAccountEvent::TwoFactorFailures);

    $this->failChallenge(4);
    assertRecorded($user, TwoFactorAccountEvent::TwoFactorFailures, details: ['count' => 3]);
});

test('the security events are on by default and the failures counted from five', function () {
    foreach (TwoFactorAccountEvent::cases() as $event) {
        $this->assertSame($event->isSecurityEvent(), $event->isNotifiedByDefault(), $event->value);
    }

    expect(TwoFactorPlugin::for(Fortress::make()->plugin(TwoFactorPlugin::make()))->getTwoFactorFailuresAlert())->toBe(5);
});

test('the security event explains itself and is undone by resetting the password', function () {
    $event = TwoFactorAccountEvent::TwoFactorRecoveryCodeUsed;

    expect($event->label())->toBe('A recovery code was used to log in');
    expect($event->lines(['count' => 4]))->toContain('Recovery codes left: 4.');
    expect($event->isCausedByApplication())->toBeFalse();
    expect($event->isRecoverableByPasswordReset())->toBeTrue();
});

test('running out of recovery codes links to new ones', function () {
    $fortress = Guardian::getCurrentOrDefaultFortress();

    $action = TwoFactorAccountEvent::TwoFactorRecoveryCodeUsed->action(['count' => 2], $fortress);

    expect(TwoFactorAccountEvent::TwoFactorRecoveryCodeUsed->lines(['count' => 2]))->toContain("Generate new ones, so you don't lose access to your account.");
    expect(TwoFactorPlugin::for($fortress)->getTwoFactorSetupUrl())->not->toBeNull();
    expect($action)->toBe(['label' => 'Generate new recovery codes', 'url' => TwoFactorPlugin::for($fortress)->getTwoFactorSetupUrl()]);
});

test('enough recovery codes keep the link to the recovery', function () {
    $event = TwoFactorAccountEvent::TwoFactorRecoveryCodeUsed;

    expect($event->action(['count' => 3], Guardian::getCurrentOrDefaultFortress()))->toBeNull();
    expect($event->lines(['count' => 3]))->not->toContain("Generate new ones, so you don't lose access to your account.");
});

test('every security event explains itself', function () {
    $fortress = Guardian::getCurrentOrDefaultFortress();

    foreach (TwoFactorAccountEvent::cases() as $event) {
        $this->assertNotEmpty($event->label(), $event->value);
        $this->assertSame($event->isSecurityEvent(), $event->lines(['count' => 3]) !== [], $event->value);
        $this->assertNull($event->action(['count' => 3], $fortress), $event->value);
    }
});

<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\Notifications;

use Datalogix\Guardian\Events\AccountEventRecorded;
use Datalogix\Guardian\Fortress;
use Datalogix\GuardianTwoFactor\Enums\TwoFactorAccountEvent;
use Datalogix\GuardianTwoFactor\Tests\Concerns\FailsTwoFactorChallenges;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Support\Facades\Event;

use function Orchestra\Testbench\Pest\defineEnvironment;

uses(FailsTwoFactorChallenges::class);

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [Fortress::make()->basic()->plugin(TwoFactorPlugin::make(twoFactorChallengeMaxAttempts: false, failuresAlert: false))]);
});

test('failures left uncounted record no security event', function () {
    [$user] = $this->createUserWithTwoFactor();
    $this->loginPendingChallenge($user);
    Event::fake([AccountEventRecorded::class]);

    $this->failChallenge(10);

    expect(TwoFactorPlugin::get()->getTwoFactorFailuresAlert())->toBeFalse();
    $this->assertNotRecorded(TwoFactorAccountEvent::TwoFactorFailures);
});

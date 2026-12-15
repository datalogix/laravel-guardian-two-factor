<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\TwoFactor;

use Datalogix\GuardianTwoFactor\Tests\Concerns\LimitsTheSmsCodesOfTheSetup;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;

use function Orchestra\Testbench\Pest\defineEnvironment;

uses(LimitsTheSmsCodesOfTheSetup::class);

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [test()->smsFortress(twoFactorSetupResendMaxAttempts: false)]);
});

beforeEach(function () {
    // The number each SMS went to.
    $this->sent = [];
});

test('false turns every limit off', function () {
    $user = $this->authenticatedUser();

    foreach (range(1, TwoFactorPlugin::DAILY_DELIVERIES + 1) as $sent) {
        $this->prepare($user, '+15551234567');
    }

    expect($this->sent)->toHaveCount(TwoFactorPlugin::DAILY_DELIVERIES + 1);
});

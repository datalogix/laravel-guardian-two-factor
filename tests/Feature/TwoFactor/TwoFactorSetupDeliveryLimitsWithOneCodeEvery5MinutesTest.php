<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\TwoFactor;

use Datalogix\GuardianTwoFactor\Tests\Concerns\LimitsTheSmsCodesOfTheSetup;

use function Orchestra\Testbench\Pest\defineEnvironment;

uses(LimitsTheSmsCodesOfTheSetup::class);

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [test()->smsFortress(twoFactorSetupResendMaxAttempts: 1)]);
});

beforeEach(function () {
    // The number each SMS went to.
    $this->sent = [];
});

test('an address gets 10 times the codes of an account', function () {
    foreach (range(1, 10) as $account) {
        $this->prepare($this->authenticatedUser(), '+1555123'.str_pad((string) $account, 4, '0', STR_PAD_LEFT));
    }

    $this->assertRefused(fn () => $this->prepare($this->authenticatedUser(), '+15559990000'));

    $this->app['request']->server->set('REMOTE_ADDR', '10.0.0.2');

    $this->prepare($this->authenticatedUser(), '+15559990000');
    expect($this->sent)->toHaveCount(11);
});

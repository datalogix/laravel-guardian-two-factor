<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\TwoFactor;

use Datalogix\GuardianTwoFactor\Tests\Concerns\LimitsTheSmsCodesOfTheSetup;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;

use function Orchestra\Testbench\Pest\defineEnvironment;

uses(LimitsTheSmsCodesOfTheSetup::class);

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [test()->smsFortress()]);
});

beforeEach(function () {
    // The number each SMS went to.
    $this->sent = [];
});

test('an account gets 10 codes a day', function () {
    $user = $this->authenticatedUser();

    for ($sent = 0; $sent < TwoFactorPlugin::DAILY_DELIVERIES; $sent++) {
        if ($sent > 0 && $sent % 3 === 0) {
            $this->travel(301)->seconds();
        }

        $this->prepare($user, '+1555123'.str_pad((string) $sent, 4, '0', STR_PAD_LEFT));
    }

    $this->travel(301)->seconds();

    $this->assertRefused(fn () => $this->prepare($user, '+15559990000'));

    $this->travel(1)->days();
    $this->prepare($user, '+15559990000');
    expect($this->sent)->toHaveCount(TwoFactorPlugin::DAILY_DELIVERIES + 1);
});

test('a number gets 3 codes every 5 minutes whatever the account', function () {
    foreach (range(1, 3) as $account) {
        $this->prepare($this->authenticatedUser(), '+1 555 123 4567');
    }

    // Typed another way, it is the same number.
    $this->assertRefused(fn () => $this->prepare($this->authenticatedUser(), '+1 (555) 123-4567'));

    $this->prepare($this->authenticatedUser(), '+15557654321');
    expect($this->sent)->toBe(['+15551234567', '+15551234567', '+15551234567', '+15557654321']);
});

test('a number gets 10 codes a day whatever the account', function () {
    for ($sent = 0; $sent < TwoFactorPlugin::DAILY_DELIVERIES; $sent++) {
        if ($sent > 0 && $sent % 3 === 0) {
            $this->travel(301)->seconds();
        }

        $this->prepare($this->authenticatedUser(), '+15551234567');
    }

    $this->travel(301)->seconds();

    $this->assertRefused(fn () => $this->prepare($this->authenticatedUser(), '+15551234567'));
});

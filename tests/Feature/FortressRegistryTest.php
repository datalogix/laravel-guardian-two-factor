<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature;

use Closure;
use Datalogix\Guardian\Exceptions\PasswordConfirmationConfigurationException;
use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\FortressRegistry;
use Datalogix\GuardianTwoFactor\Exceptions\TwoFactorConfigurationException;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;

test('validate throws when two-factor can be turned on but never asked for', function () {
    $registry = new FortressRegistry;
    $registry->register(Fortress::make()->id('default')->default()->passwordConfirmation()->plugin(TwoFactorPlugin::make(twoFactorChallenge: false)));

    $this->expectException(TwoFactorConfigurationException::class);
    $this->expectExceptionMessage(TwoFactorConfigurationException::setupWithoutChallenge('default')->getMessage());

    $registry->validate();
});

test('validate accepts a challenge without a setup page', function () {
    $registry = new FortressRegistry;
    $registry->register(Fortress::make()->id('default')->default()->plugin(TwoFactorPlugin::make(twoFactorSetup: false)));

    $registry->validate();

    $this->addToAssertionCount(1);
});

test('validate throws when a feature asks for a confirmed password without the page', function (string $name, Closure $enable) {
    $registry = new FortressRegistry;
    $registry->register($enable(Fortress::make()->id('default')->default()->login()));

    $this->expectException(PasswordConfirmationConfigurationException::class);
    $this->expectExceptionMessage(PasswordConfirmationConfigurationException::missing('default', $name)->getMessage());

    $registry->validate();
})->with([
    'twoFactor' => ['twoFactor', fn (Fortress $fortress) => $fortress->plugin(TwoFactorPlugin::make())],
]);

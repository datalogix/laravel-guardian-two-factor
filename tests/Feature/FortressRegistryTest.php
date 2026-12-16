<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature;

use Closure;
use Datalogix\Guardian\AbstractPlugin;
use Datalogix\Guardian\Exceptions\PasswordConfirmationConfigurationException;
use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\FortressRegistry;
use Datalogix\GuardianTwoFactor\Enums\TwoFactorMethod;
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

/**
 * Stands for the e-mail login plugin, which this package doesn't depend on: found by its id.
 */
function emailLoginPlugin(): AbstractPlugin
{
    return new class extends AbstractPlugin
    {
        public function getId(): string
        {
            return 'email-login';
        }
    };
}

test('validate throws when the codes go by e-mail to whoever can log in by e-mail', function () {
    $registry = new FortressRegistry;
    $registry->register(Fortress::make()->id('default')->default()->passwordConfirmation()
        ->plugin(emailLoginPlugin())
        ->plugin(TwoFactorPlugin::make(method: TwoFactorMethod::Email)));

    $this->expectException(TwoFactorConfigurationException::class);
    $this->expectExceptionMessage(TwoFactorConfigurationException::emailWithEmailLogin('default')->getMessage());

    $registry->validate();
});

test('validate accepts logging in by e-mail with another method', function (TwoFactorMethod $method) {
    $registry = new FortressRegistry;
    $registry->register(Fortress::make()->id('default')->default()->passwordConfirmation()
        ->plugin(emailLoginPlugin())
        ->plugin(TwoFactorPlugin::make(method: $method, sendSmsCodeUsing: fn () => null)));

    $registry->validate();

    $this->addToAssertionCount(1);
})->with([TwoFactorMethod::Totp, TwoFactorMethod::Sms]);

test('validate accepts the codes by e-mail without logging in by e-mail', function () {
    $registry = new FortressRegistry;
    $registry->register(Fortress::make()->id('default')->default()->passwordConfirmation()->plugin(TwoFactorPlugin::make(method: TwoFactorMethod::Email)));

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

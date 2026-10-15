<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature;

use Closure;
use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\FortressRegistry;
use Datalogix\GuardianPluginKit\Exceptions\PasswordConfirmationConfigurationException;
use Datalogix\GuardianTwoFactor\Exceptions\TwoFactorConfigurationException;
use Datalogix\GuardianTwoFactor\Tests\TestCase;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use PHPUnit\Framework\Attributes\DataProvider;

class FortressRegistryTest extends TestCase
{
    public function test_validate_throws_when_two_factor_can_be_turned_on_but_never_asked_for(): void
    {
        $registry = new FortressRegistry;
        $registry->register(Fortress::make()->id('default')->default()->passwordConfirmation()->plugin(TwoFactorPlugin::make(challengeRouteAction: false)));

        $this->expectException(TwoFactorConfigurationException::class);
        $this->expectExceptionMessage(TwoFactorConfigurationException::setupWithoutChallenge('default')->getMessage());

        $registry->validate();
    }

    public function test_validate_accepts_a_challenge_without_a_setup_page(): void
    {
        $registry = new FortressRegistry;
        $registry->register(Fortress::make()->id('default')->default()->plugin(TwoFactorPlugin::make(setupRouteAction: false)));

        $registry->validate();

        $this->addToAssertionCount(1);
    }

    public static function featuresAskingForTheConfirmedPassword(): array
    {
        return [
            'twoFactor' => ['twoFactor', fn (Fortress $fortress) => $fortress->plugin(TwoFactorPlugin::make())],
        ];
    }

    #[DataProvider('featuresAskingForTheConfirmedPassword')]
    public function test_validate_throws_when_a_feature_asks_for_a_confirmed_password_without_the_page(string $name, Closure $enable): void
    {
        $registry = new FortressRegistry;
        $registry->register($enable(Fortress::make()->id('default')->default()->login()));

        $this->expectException(PasswordConfirmationConfigurationException::class);
        $this->expectExceptionMessage(PasswordConfirmationConfigurationException::missing('default', $name)->getMessage());

        $registry->validate();
    }
}

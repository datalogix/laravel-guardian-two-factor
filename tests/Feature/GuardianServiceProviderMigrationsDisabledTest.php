<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature;

use Datalogix\Guardian\Fortress;
use Datalogix\GuardianTwoFactor\Tests\TestCase;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;

class GuardianServiceProviderMigrationsDisabledTest extends TestCase
{
    protected function fortresses(): array
    {
        return [Fortress::make()->basic()->plugin(TwoFactorPlugin::make(rememberOnDevice: true))->emailVerification()];
    }

    protected function getEnvironmentSetUp($app): void
    {
        parent::getEnvironmentSetUp($app);

        $app['config']->set('guardian.migrations', false);
    }

    public function test_the_migrations_are_not_loaded_when_disabled(): void
    {
        $paths = implode('|', $this->app->make('migrator')->paths());

        $this->assertStringNotContainsString('add_two_factor_columns_to_users_table', $paths);
        $this->assertStringNotContainsString('create_two_factor_trusted_devices_table', $paths);
    }
}

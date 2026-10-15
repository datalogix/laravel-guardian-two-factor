<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature;

use Datalogix\GuardianTwoFactor\Tests\TestCase;

class GuardianServiceProviderUndoingMigrationsTest extends TestCase
{
    protected array $argv = [];

    protected function getEnvironmentSetUp($app): void
    {
        parent::getEnvironmentSetUp($app);

        $this->argv = $_SERVER['argv'];
        $_SERVER['argv'] = ['artisan', 'migrate:rollback'];
    }

    protected function tearDown(): void
    {
        $_SERVER['argv'] = $this->argv;

        parent::tearDown();
    }

    public function test_rolling_back_finds_the_migrations_of_features_turned_off(): void
    {
        $paths = implode('|', $this->app->make('migrator')->paths());

        $this->assertStringContainsString('add_two_factor_columns_to_users_table', $paths);
        $this->assertStringContainsString('create_two_factor_trusted_devices_table', $paths);
    }
}

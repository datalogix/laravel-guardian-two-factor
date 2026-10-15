<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature;

use Datalogix\Guardian\Fortress;
use Datalogix\GuardianPluginKit\Testing\Attributes\WithFortresses;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TwoFactorUser;
use Datalogix\GuardianTwoFactor\Tests\TestCase;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Console\Scheduling\Schedule;

class GuardianServiceProviderTest extends TestCase
{
    public function test_two_factor_user_is_resolvable_and_scoped(): void
    {
        $this->assertInstanceOf(TwoFactorUser::class, $this->app->make(TwoFactorUser::class));
        $this->assertSame($this->app->make(TwoFactorUser::class), $this->app->make(TwoFactorUser::class));
    }

    #[WithFortresses('withTwoFactorRemembered')]
    public function test_booting_leaves_the_schedule_unmade_until_it_is_needed(): void
    {
        $this->assertFalse($this->app->resolved(Schedule::class));

        $events = collect($this->app->make(Schedule::class)->events())->map(fn ($event) => $event->command ?? '')->implode('|');

        $this->assertStringContainsString('guardian:prune', $events);
    }

    protected function withTwoFactorRemembered(): array
    {
        return [Fortress::make()->basic()->plugin(TwoFactorPlugin::make(rememberOnDevice: true))];
    }

    protected function withTwoFactor(): array
    {
        return [Fortress::make()->basic()->plugin(TwoFactorPlugin::make())];
    }

    #[WithFortresses('withTwoFactor')]
    public function test_two_factor_migration_is_loaded_but_not_trusted_devices(): void
    {
        $paths = implode('|', $this->app->make('migrator')->paths());

        $this->assertStringContainsString('add_two_factor_columns_to_users_table', $paths);
        $this->assertStringNotContainsString('create_two_factor_trusted_devices_table', $paths);
    }

    public function test_two_factor_migrations_are_not_loaded_without_the_plugin(): void
    {
        $paths = implode('|', $this->app->make('migrator')->paths());

        $this->assertStringNotContainsString('add_two_factor_columns_to_users_table', $paths);
        $this->assertStringNotContainsString('create_two_factor_trusted_devices_table', $paths);
    }
}

<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature;

use Datalogix\Guardian\Fortress;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Console\Scheduling\Schedule;

use function Orchestra\Testbench\Pest\defineEnvironment;

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [Fortress::make()->basic()->plugin(TwoFactorPlugin::make(rememberOnDevice: true))]);
});

test('trusted devices migration is loaded', function () {
    $paths = implode('|', $this->loadedMigrations());

    expect($paths)->toContain('add_two_factor_columns_to_users_table');
    expect($paths)->toContain('create_two_factor_trusted_devices_table');
});

test('trusted device pruning is scheduled daily', function () {
    $events = collect($this->app->make(Schedule::class)->events())
        ->map(fn ($event) => $event->command ?? '')
        ->implode('|');

    expect($events)->toContain('guardian:prune');
});

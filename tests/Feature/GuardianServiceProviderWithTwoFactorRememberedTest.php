<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature;

use Datalogix\Guardian\Fortress;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Console\Scheduling\Schedule;

use function Orchestra\Testbench\Pest\defineEnvironment;

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [Fortress::make()->basic()->plugin(TwoFactorPlugin::make(rememberOnDevice: true))]);
});

test('booting leaves the schedule unmade until it is needed', function () {
    expect($this->app->resolved(Schedule::class))->toBeFalse();

    $events = collect($this->app->make(Schedule::class)->events())->map(fn ($event) => $event->command ?? '')->implode('|');

    expect($events)->toContain('guardian:prune');
});

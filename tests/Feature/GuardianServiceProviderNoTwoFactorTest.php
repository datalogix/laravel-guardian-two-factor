<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature;

use Illuminate\Console\Scheduling\Schedule;

test('trusted device pruning is not scheduled', function () {
    $events = collect($this->app->make(Schedule::class)->events())
        ->map(fn ($event) => $event->command ?? $event->description ?? '')
        ->implode('|');

    expect($events)->not->toContain('guardian:prune');
});

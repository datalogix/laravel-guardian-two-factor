<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature;

use Datalogix\Guardian\Fortress;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;

use function Orchestra\Testbench\Pest\defineEnvironment;

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [Fortress::make()->basic()->plugin(TwoFactorPlugin::make())]);
});

test('two-factor migration is loaded but not trusted devices', function () {
    $paths = implode('|', $this->loadedMigrations());

    expect($paths)->toContain('add_two_factor_columns_to_users_table');
    expect($paths)->not->toContain('create_two_factor_trusted_devices_table');
});

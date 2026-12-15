<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature;

use Datalogix\Guardian\Fortress;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;

use function Orchestra\Testbench\Pest\defineEnvironment;

defineEnvironment(function ($app) {
    $app['config']->set('guardian.migrations', false);

    $this->withFortresses(fn (): array => [Fortress::make()->basic()->plugin(TwoFactorPlugin::make(rememberOnDevice: true))->emailVerification()]);
});

test('the migrations are not loaded when disabled', function () {
    $paths = implode('|', $this->loadedMigrations());

    expect($paths)->not->toContain('add_two_factor_columns_to_users_table');
    expect($paths)->not->toContain('create_two_factor_trusted_devices_table');
});

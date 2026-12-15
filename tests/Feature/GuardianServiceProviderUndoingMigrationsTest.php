<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature;

use function Orchestra\Testbench\Pest\defineEnvironment;

defineEnvironment(function () {
    $this->argv = $_SERVER['argv'];
    $_SERVER['argv'] = ['artisan', 'migrate:rollback'];
});

afterEach(function () {
    $_SERVER['argv'] = $this->argv;
});

test('rolling back finds the migrations of features turned off', function () {
    $paths = implode('|', $this->loadedMigrations());

    expect($paths)->toContain('add_two_factor_columns_to_users_table');
    expect($paths)->toContain('create_two_factor_trusted_devices_table');
});

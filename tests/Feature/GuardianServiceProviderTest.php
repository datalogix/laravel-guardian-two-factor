<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature;

use Datalogix\GuardianTwoFactor\Support\TwoFactor\TwoFactorUser;

test('two-factor user is resolvable and scoped', function () {
    expect($this->app->make(TwoFactorUser::class))->toBeInstanceOf(TwoFactorUser::class);
    expect($this->app->make(TwoFactorUser::class))->toBe($this->app->make(TwoFactorUser::class));
});

test('two-factor migrations are not loaded without the plugin', function () {
    $paths = implode('|', $this->loadedMigrations());

    expect($paths)->not->toContain('add_two_factor_columns_to_users_table');
    expect($paths)->not->toContain('create_two_factor_trusted_devices_table');
});

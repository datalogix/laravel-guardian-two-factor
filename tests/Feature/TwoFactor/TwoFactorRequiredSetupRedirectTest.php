<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\TwoFactor;

use Datalogix\Guardian\Fortress;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Support\Facades\Route;

use function Orchestra\Testbench\Pest\defineEnvironment;

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [Fortress::make()->basic()->plugin(TwoFactorPlugin::make())]);
});

test('a route of the application with the setup middleware sends a user required to set it up there, kept as the intended page', function () {
    TwoFactorPlugin::get()->configure(requireSetupOnLogin: true);
    Route::middleware(['web', TwoFactorPlugin::get()->getTwoFactorSetupMiddleware()])->get('/reports', fn () => 'reports');
    $this->actingAs($this->createUser());

    $response = $this->get('/reports');

    $response->assertRedirect(TwoFactorPlugin::get()->getTwoFactorSetupUrl());
    expect(session('url.intended'))->toBe(url('/reports'));
});

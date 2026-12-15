<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\Auth;

use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\Guardian\Testing\Fixtures\Plugins\DashboardPlugin;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;

use function Orchestra\Testbench\Pest\defineEnvironment;

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [Fortress::make()->basic()->plugin(DashboardPlugin::make())->plugin(TwoFactorPlugin::make())]);
});

test('the page is listed among the core ones in order', function () {
    $pages = Guardian::getAuthenticatedPages();

    expect(array_column($pages, 'page'))->toBe(['dashboard', 'two-factor-setup']);
    expect($pages[1]['url'])->toBe(TwoFactorPlugin::get()->getTwoFactorSetupUrl());
    expect(array_column($pages, 'isDangerous'))->toBe([false, false]);
});

test('the page gets the logged in layout once logged in', function () {
    $fortress = Guardian::getDefaultFortress()->authenticatedLayout('layouts.app');

    expect($fortress->usesAuthenticatedLayout('two-factor-setup'))->toBeTrue();
    expect($fortress->getLayoutForPage('two-factor-setup'))->toBe('layouts.app');
    expect($fortress->getLayoutForPage('two-factor-setup', isAuthenticated: false))->not->toBe('layouts.app');
});

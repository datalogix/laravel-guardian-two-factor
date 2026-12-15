<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\Framework\Inertia;

use Datalogix\Guardian\Enums\Framework;
use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Framework\FrameworkResolver;
use Datalogix\GuardianTwoFactor\Framework\Inertia\Controllers\TwoFactorChallengeController;
use Datalogix\GuardianTwoFactor\Framework\Inertia\Controllers\TwoFactorSetupController;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Support\Facades\Route;

use function Orchestra\Testbench\Pest\defineEnvironment;

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [
        Fortress::make()->inertia()->basic()->plugin(TwoFactorPlugin::make()),
    ]);
});

test('pages get their submit endpoint', function () {
    $submit = Route::getRoutes()->getByName('auth.two-factor.challenge.submit');

    $this->assertNotNull($submit, 'auth.two-factor.challenge.submit is not registered');
    expect($submit->methods())->toBe(['POST']);
    expect($submit->getActionName())->toBe(TwoFactorChallengeController::class.'@submit');
});

test('two-factor setup registers all of its endpoints', function () {
    foreach (array_keys(TwoFactorSetupController::endpoints()) as $endpoint) {
        $this->assertNotNull(
            Route::getRoutes()->getByName("auth.two-factor.setup.{$endpoint}"),
            "auth.two-factor.setup.{$endpoint} is not registered"
        );
    }

    $destroy = Route::getRoutes()->getByName('auth.two-factor.setup.trusted-devices.destroy');

    expect($destroy->wheres)->toBe(['device' => '[0-9]+']);
    expect($destroy->methods())->toBe(['DELETE']);
});

test('endpoints keep the page middleware', function () {
    $page = Route::getRoutes()->getByName('auth.two-factor.setup');
    $prepare = Route::getRoutes()->getByName('auth.two-factor.setup.prepare');

    expect($prepare->middleware())->toBe($page->middleware());
});

test('page components are named after the prefix and the page', function () {
    $default = Fortress::make()->inertia();
    $adapter = app(FrameworkResolver::class)->adapter(Framework::Inertia);

    expect($adapter->componentFor('two-factor-setup', $default))->toBe('Guardian/TwoFactorSetup');
    expect($adapter->componentFor('two-factor-challenge', $default))->toBe('Guardian/TwoFactorChallenge');
});

<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature;

use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\Guardian\Http\Responses\LoginResponse;
use Datalogix\Guardian\Http\Responses\RegisterResponse;
use Datalogix\GuardianTwoFactor\Http\Middleware\RedirectIfTwoFactorSetupRequired;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Http\Request;

use function Orchestra\Testbench\Pest\defineEnvironment;

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [
        Fortress::make()->basic()->emailVerification(isRequired: false)->plugin(TwoFactorPlugin::make(requireSetupOnLogin: true))
            ->authenticatedMiddleware('ping', 'ping'),
    ]);
});

test('its requirement comes before the core ones', function () {
    expect(array_keys(Guardian::getDefaultFortress()->getAuthenticatedRequirements()))->toBe(['two-factor-setup', 'email-verification']);
});

test('a requirement placed first sends the user to its page', function () {
    $this->actingAs($this->createUser());
    Guardian::getDefaultFortress()->authenticatedRequirement(
        'accept-terms',
        fn (?Authenticatable $user, Fortress $fortress) => $user instanceof Authenticatable && $fortress->getId() === 'default',
        fn () => url('/terms'),
        before: 'two-factor-setup',
    );

    expect((new LoginResponse)->toResponse(Request::create('/'))->getTargetUrl())->toBe(url('/terms'));
    expect((new RegisterResponse)->toResponse(Request::create('/'))->getTargetUrl())->toBe(url('/terms'));
});

test('a requirement met lets the next one redirect', function () {
    $this->actingAs($this->createUser());
    Guardian::getDefaultFortress()->authenticatedRequirement('accept-terms', fn () => false, fn () => url('/terms'), after: 'two-factor-setup');

    expect((new LoginResponse)->toResponse(Request::create('/'))->getTargetUrl())->toBe(TwoFactorPlugin::get()->getTwoFactorSetupUrl());
});

test('its requirement is removed', function () {
    $this->actingAs($this->createUser());
    Guardian::getDefaultFortress()->withoutAuthenticatedRequirement('two-factor-setup');

    expect(Guardian::findUnmetAuthenticatedRequirement(Guardian::user()))->toBeNull();
});

test('the two-factor setup middleware runs before those added', function () {
    $middleware = Guardian::getDefaultFortress()->getAuthenticatedMiddleware();

    expect(array_slice($middleware, -2))->toBe([RedirectIfTwoFactorSetupRequired::class, 'ping']);
});

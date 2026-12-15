<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\Http;

use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Http\Responses\LoginResponse;
use Datalogix\Guardian\Http\Responses\RegisterResponse;
use Datalogix\GuardianTwoFactor\Http\Responses\TwoFactorChallengeResponse;
use Datalogix\GuardianTwoFactor\Http\Responses\TwoFactorSetupResponse;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Http\Request;

use function Orchestra\Testbench\Pest\defineEnvironment;

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [Fortress::make()->basic()->emailVerification(isRequired: false)->plugin(TwoFactorPlugin::make(requireSetupOnLogin: true))]);
});

test('login response redirects to two-factor setup when required', function () {
    $user = $this->createUser();
    $this->actingAs($user);

    $response = (new LoginResponse)->toResponse(Request::create('/'));

    expect($response->getTargetUrl())->toBe(TwoFactorPlugin::get()->getTwoFactorSetupFeature()->getUrl());
});

test('register response redirects to two-factor setup when required', function () {
    $user = $this->createUser();
    $this->actingAs($user);

    $response = (new RegisterResponse)->toResponse(Request::create('/'));

    expect($response->getTargetUrl())->toBe(TwoFactorPlugin::get()->getTwoFactorSetupFeature()->getUrl());
});

test('two-factor challenge response redirects to the challenge page', function () {
    $response = (new TwoFactorChallengeResponse)->toResponse(Request::create('/'));

    expect($response->getTargetUrl())->toBe(TwoFactorPlugin::get()->getTwoFactorChallengeFeature()->getUrl());
});

test('two-factor setup response redirects to the setup page', function () {
    $response = (new TwoFactorSetupResponse)->toResponse(Request::create('/'));

    expect($response->getTargetUrl())->toBe(TwoFactorPlugin::get()->getTwoFactorSetupFeature()->getUrl());
});

test('login response redirects to setup for an unauthenticated pending setup', function () {
    $user = $this->createUser();
    TwoFactorPlugin::get()->startPendingTwoFactorSetup($user, remember: true);

    $response = (new LoginResponse)->toResponse(Request::create('/'));

    expect($response->getTargetUrl())->toBe(TwoFactorPlugin::get()->getTwoFactorSetupFeature()->getUrl());
});

test('login response does not redirect to setup for a guest without a pending setup', function () {
    $response = (new LoginResponse)->toResponse(Request::create('/'));

    expect($response->getTargetUrl())->not->toBe(TwoFactorPlugin::get()->getTwoFactorSetupFeature()->getUrl());
});

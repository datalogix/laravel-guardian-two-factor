<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\TwoFactor;

use Datalogix\Guardian\Fortress;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;

use function Orchestra\Testbench\Pest\defineEnvironment;

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [Fortress::make()->basic()->plugin(TwoFactorPlugin::make(requireSetupOnLogin: true))]);
});

test('the setup page is reachable by an unauthenticated user with a pending setup', function () {
    $user = $this->createUser();
    TwoFactorPlugin::get()->startPendingTwoFactorSetup($user, remember: true);

    $response = $this->get('/two-factor/setup');

    $response->assertOk();
});

test('the setup page redirects and clears state for a deleted pending user', function () {
    $user = $this->createUser();
    TwoFactorPlugin::get()->startPendingTwoFactorSetup($user, remember: true);
    $user->delete();

    $response = $this->get('/two-factor/setup');

    $response->assertRedirect();
    expect($response->headers->get('Location'))->toContain('/login');
    expect(TwoFactorPlugin::get()->hasPendingTwoFactorSetup())->toBeFalse();
});

test('the setup page refuses a user blocked since logging in', function () {
    $user = $this->createUser();
    TwoFactorPlugin::get()->startPendingTwoFactorSetup($user, remember: true);
    $user->forceFill(['can_access' => false])->save();

    $this->get('/two-factor/setup')->assertForbidden();
});

<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\Framework\Inertia;

use Datalogix\Guardian\Fortress;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Support\Facades\Hash;
use PragmaRX\Google2FA\Google2FA;

use function Orchestra\Testbench\Pest\defineEnvironment;

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [Fortress::make()->inertia()->basic()->plugin(TwoFactorPlugin::make(requireSetupOnLogin: true))]);
});

test('a user without two-factor finishes the setup before being logged in', function () {
    $user = $this->createUser(['email' => 'setup@example.com', 'password' => Hash::make('secret123')]);

    session(['url.intended' => url('/somewhere')]);

    $this->inertiaPost('/login', ['identifier' => 'setup@example.com', 'password' => 'secret123'])
        ->assertRedirect(url('/two-factor/setup'));

    $this->assertGuest();

    $this->assertInertiaPage($this->inertiaGet('/two-factor/setup'), 'Guardian/TwoFactorSetup', ['enabled' => false, 'authenticated' => false]);

    $this->inertiaPost('/two-factor/setup/prepare')->assertRedirect();
    $secret = $this->inertiaGet('/two-factor/setup')->json('props.secret');
    expect($secret)->not->toBeEmpty();

    $this->inertiaPost('/two-factor/setup/enable', ['code' => app(Google2FA::class)->getCurrentOtp($secret)])
        ->assertRedirect();

    $page = $this->inertiaGet('/two-factor/setup');

    $this->assertInertiaPage($page, 'Guardian/TwoFactorSetup', [
        'enabled' => true,
        'awaitingContinueAfterSetup' => true,
    ]);
    expect($page->json('props.recoveryCodes'))->toHaveCount(8);
    $this->assertGuest();

    $this->assertInertiaPage($this->inertiaGet('/two-factor/setup'), 'Guardian/TwoFactorSetup', ['awaitingContinueAfterSetup' => true]);

    $this->from('/two-factor/setup')->inertiaPost('/two-factor/setup/continue')->assertRedirect(url('/somewhere'));
    $this->assertAuthenticatedAs($user);

    $this->assertInertiaPage($this->inertiaGet('/two-factor/setup'), 'Guardian/TwoFactorSetup', ['awaitingContinueAfterSetup' => false]);
    $this->from('/two-factor/setup')->inertiaPost('/two-factor/setup/continue')->assertRedirect(url('/two-factor/setup'));
});

test('continue is refused to a user who did not just finish the setup', function () {
    $this->actingAs($this->createUser());

    $this->from('/two-factor/setup')->inertiaPost('/two-factor/setup/continue')->assertRedirect(url('/two-factor/setup'));
});

test('continue sends guests to the login', function () {
    $this->inertiaPost('/two-factor/setup/continue')->assertRedirect(url('/login'));
});

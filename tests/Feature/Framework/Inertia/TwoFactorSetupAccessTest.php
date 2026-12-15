<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\Framework\Inertia;

use Datalogix\Guardian\Fortress;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Support\Facades\Hash;
use PragmaRX\Google2FA\Google2FA;

use function Orchestra\Testbench\Pest\defineEnvironment;

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [Fortress::make()->inertia()->basic()->emailVerification(isRequired: true)->plugin(TwoFactorPlugin::make(requireSetupOnLogin: true))]);
});

function finishSetupWhileLoggingIn(): void
{
    test()->createUser(['email' => 'setup@example.com', 'password' => Hash::make('secret123'), 'email_verified_at' => null]);

    test()->inertiaPost('/login', ['identifier' => 'setup@example.com', 'password' => 'secret123'])
        ->assertRedirect(url('/two-factor/setup'));

    test()->inertiaPost('/two-factor/setup/prepare')->assertRedirect();
    $secret = test()->inertiaGet('/two-factor/setup')->json('props.secret');

    test()->inertiaPost('/two-factor/setup/enable', ['code' => app(Google2FA::class)->getCurrentOtp($secret)])
        ->assertRedirect();
}

test('a logged in user goes through the middleware of the account pages', function () {
    $this->actingAs($this->createUser(['email_verified_at' => null]));

    $this->inertiaGet('/two-factor/setup')->assertRedirect(url('/email-verification/prompt'));
});

test('the recovery codes are shown before the e-mail verification takes over', function () {
    finishSetupWhileLoggingIn();

    $page = $this->inertiaGet('/two-factor/setup');

    $this->assertInertiaPage($page, 'Guardian/TwoFactorSetup', ['awaitingContinueAfterSetup' => true]);
    expect($page->json('props.recoveryCodes'))->toHaveCount(8);

    $this->from('/two-factor/setup')->inertiaPost('/two-factor/setup/continue')
        ->assertRedirect(url('/email-verification/prompt'));
});

test('leaving the page without continuing keeps the log in waiting', function () {
    finishSetupWhileLoggingIn();

    $this->assertInertiaPage($this->inertiaGet('/two-factor/setup'), 'Guardian/TwoFactorSetup', ['awaitingContinueAfterSetup' => true]);

    $this->get('/email-verification/prompt');

    $this->assertGuest();
    $this->assertInertiaPage($this->inertiaGet('/two-factor/setup'), 'Guardian/TwoFactorSetup', ['awaitingContinueAfterSetup' => true, 'recoveryCodes' => []]);
});

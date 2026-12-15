<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\Framework\Inertia;

use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Testing\Fixtures\Steps\AcceptTermsStep;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Support\Facades\Hash;
use PragmaRX\Google2FA\Google2FA;

use function Orchestra\Testbench\Pest\defineEnvironment;

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [Fortress::make()->inertia()->basic()->plugin(TwoFactorPlugin::make(requireSetupOnLogin: true))->authenticationStep('accept-terms', AcceptTermsStep::class)]);
});

test('continuing goes on with the next step of the log in', function () {
    $this->createUser(['name' => 'Needs Terms', 'email' => 'setup@example.com', 'password' => Hash::make('secret123')]);

    $this->inertiaPost('/login', ['identifier' => 'setup@example.com', 'password' => 'secret123'])
        ->assertRedirect(url('/two-factor/setup'));

    $this->inertiaPost('/two-factor/setup/prepare')->assertRedirect();
    $secret = $this->inertiaGet('/two-factor/setup')->json('props.secret');

    $this->inertiaPost('/two-factor/setup/enable', ['code' => app(Google2FA::class)->getCurrentOtp($secret)])
        ->assertRedirect();

    $page = $this->inertiaGet('/two-factor/setup');
    $this->assertInertiaPage($page, 'Guardian/TwoFactorSetup', ['enabled' => true, 'awaitingContinueAfterSetup' => true]);
    expect($page->json('props.recoveryCodes'))->toHaveCount(8);

    $this->from('/two-factor/setup')->inertiaPost('/two-factor/setup/continue')->assertRedirect(url('/terms'));

    $this->assertGuest();
    expect(TwoFactorPlugin::get()->hasPendingTwoFactorSetup())->toBeFalse();
    $this->inertiaGet('/two-factor/setup')->assertRedirect(url('/login'));
});

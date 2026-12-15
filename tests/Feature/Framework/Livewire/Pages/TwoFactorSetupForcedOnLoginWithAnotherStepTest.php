<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\Framework\Livewire\Pages;

use Datalogix\Guardian\Actions\Login;
use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\Guardian\Testing\Fixtures\Steps\AcceptTermsStep;
use Datalogix\GuardianTwoFactor\Framework\Livewire\Pages\TwoFactorSetup;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Support\Facades\Hash;
use Livewire\Livewire;
use PragmaRX\Google2FA\Google2FA;

use function Orchestra\Testbench\Pest\defineEnvironment;

pest()->group('livewire');

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [Fortress::make()->basic()->plugin(TwoFactorPlugin::make(requireSetupOnLogin: true))->authenticationStep('accept-terms', AcceptTermsStep::class)]);
});

test('continuing goes on with the next step of the log in', function () {
    $user = $this->createUser(['name' => 'Needs Terms', 'password' => Hash::make('secret123')]);

    app(Login::class)(['identifier' => $user->email, 'password' => 'secret123']);

    $component = Livewire::test(TwoFactorSetup::class)->call('prepare');
    $code = app(Google2FA::class)->getCurrentOtp($component->get('secret'));

    $component->set('code', $code)->call('enable');
    expect($component->get('awaitingContinueAfterSetup'))->toBeTrue();

    $component->call('continueAfterSetup')->assertRedirect(url('/terms'));

    expect(Guardian::isAuthenticated())->toBeFalse();
    expect(TwoFactorPlugin::get()->hasPendingTwoFactorSetup())->toBeFalse();
    expect(Guardian::getAuthenticationStep('accept-terms')->hasPendingState())->toBeTrue();
});

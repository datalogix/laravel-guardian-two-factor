<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\Framework\Livewire\Pages;

use Datalogix\Guardian\Actions\Login;
use Datalogix\Guardian\Fortress;
use Datalogix\GuardianTwoFactor\Framework\Livewire\Pages\TwoFactorSetup;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Support\Facades\Hash;
use Livewire\Livewire;
use PragmaRX\Google2FA\Google2FA;

use function Orchestra\Testbench\Pest\defineEnvironment;

pest()->group('livewire');

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [Fortress::make()->product()->default()->plugin(TwoFactorPlugin::make(requireSetupOnLogin: true))]);
});

test('continuing sends an unverified user to the verification prompt', function () {
    $user = $this->createUser(['password' => Hash::make('secret123'), 'email_verified_at' => null]);

    app(Login::class)(['identifier' => $user->email, 'password' => 'secret123']);

    $component = Livewire::test(TwoFactorSetup::class)->call('prepare');
    $code = app(Google2FA::class)->getCurrentOtp($component->get('secret'));

    $component->set('code', $code)->call('enable');

    $component->call('continueAfterSetup')->assertRedirect(url('/email-verification/prompt'));
});

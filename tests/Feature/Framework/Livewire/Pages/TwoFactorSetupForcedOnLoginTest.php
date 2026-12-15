<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\Framework\Livewire\Pages;

use Datalogix\Guardian\Actions\Login;
use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\Guardian\Support\Flow\PostAuthenticationFlowResult;
use Datalogix\GuardianTwoFactor\Framework\Livewire\Pages\TwoFactorSetup;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Support\Facades\Hash;
use Livewire\Livewire;
use PragmaRX\Google2FA\Google2FA;

use function Orchestra\Testbench\Pest\defineEnvironment;

pest()->group('livewire');

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [Fortress::make()->basic()->plugin(TwoFactorPlugin::make(requireSetupOnLogin: true))]);
});

test('completing forced setup and continuing authenticates the user', function () {
    $user = $this->createUser(['password' => Hash::make('secret123')]);
    session(['url.intended' => url('/somewhere')]);

    $result = app(Login::class)(['identifier' => $user->email, 'password' => 'secret123']);
    expect($result)->toEqual(PostAuthenticationFlowResult::pending('two-factor-setup'));
    expect(Guardian::isAuthenticated())->toBeFalse();

    $component = Livewire::test(TwoFactorSetup::class)->call('prepare');
    $code = app(Google2FA::class)->getCurrentOtp($component->get('secret'));

    $component->set('code', $code)->call('enable');
    expect($component->get('awaitingContinueAfterSetup'))->toBeTrue();
    expect($component->get('recoveryCodes'))->toHaveCount(8);
    expect(Guardian::isAuthenticated())->toBeFalse();

    $component->call('continueAfterSetup')->assertRedirect(url('/somewhere'));

    expect(Guardian::isAuthenticated())->toBeTrue();
    expect(Guardian::user()->is($user->fresh()))->toBeTrue();
});

test('continue after setup is a no op when not awaiting', function () {
    $this->actingAs($this->createUser());
    Guardian::markPasswordConfirmed();

    Livewire::test(TwoFactorSetup::class)->call('continueAfterSetup')->assertNoRedirect();
});

test('a guest is sent to the login and keeps the page asked for before', function () {
    session(['url.intended' => url('/somewhere')]);

    Livewire::test(TwoFactorSetup::class)->assertRedirect(url('/login'));

    expect(session('url.intended'))->toBe(url('/somewhere'));
});

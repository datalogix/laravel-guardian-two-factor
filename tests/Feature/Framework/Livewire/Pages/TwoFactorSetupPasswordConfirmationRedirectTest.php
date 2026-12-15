<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\Framework\Livewire\Pages;

use Datalogix\Guardian\Fortress;
use Datalogix\GuardianTwoFactor\Framework\Livewire\Pages\TwoFactorSetup;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Livewire\Livewire;

use function Orchestra\Testbench\Pest\defineEnvironment;

pest()->group('livewire');

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [Fortress::make()->basic()->plugin(TwoFactorPlugin::make())]);
});

test('prepare redirects to password confirmation when not recently confirmed', function () {
    $this->actingAs($this->createUser());

    Livewire::test(TwoFactorSetup::class)
        ->call('prepare')
        ->assertRedirect();
});

test('enable redirects to password confirmation when not recently confirmed', function () {
    $this->actingAs($this->createUser());

    Livewire::test(TwoFactorSetup::class)
        ->set('code', '123456')
        ->call('enable')
        ->assertRedirect();
});

test('disable redirects to password confirmation when not recently confirmed', function () {
    $this->actingAs($this->createUser());

    Livewire::test(TwoFactorSetup::class)
        ->call('disable')
        ->assertRedirect();
});

test('regenerate recovery codes redirects to password confirmation when not recently confirmed', function () {
    $this->actingAs($this->createUser());

    Livewire::test(TwoFactorSetup::class)
        ->call('regenerateRecoveryCodes')
        ->assertRedirect();
});

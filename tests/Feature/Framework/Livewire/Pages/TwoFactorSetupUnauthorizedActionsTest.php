<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\Framework\Livewire\Pages;

use Datalogix\Guardian\Fortress;
use Datalogix\GuardianTwoFactor\Framework\Livewire\Pages\TwoFactorSetup;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Livewire\Livewire;

use function Orchestra\Testbench\Pest\defineEnvironment;

pest()->group('livewire');

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [Fortress::make()->basic()->plugin(TwoFactorPlugin::make(requireSetupOnLogin: true))]);
});

function componentWithADeletedPendingUser()
{
    $user = test()->createUser();
    TwoFactorPlugin::get()->startPendingTwoFactorSetup($user, remember: true);

    $component = Livewire::test(TwoFactorSetup::class)->assertOk();

    $user->delete();

    return $component;
}

test('prepare is a no op once the pending user no longer exists', function () {
    componentWithADeletedPendingUser()->call('prepare')->assertSet('secret', null);
});

test('enable is a no op once the pending user no longer exists', function () {
    componentWithADeletedPendingUser()->set('code', '123456')->call('enable')
        ->assertSet('enabled', false)
        ->assertSet('recoveryCodes', []);
});

test('disable is a no op once the pending user no longer exists', function () {
    componentWithADeletedPendingUser()->call('disable')
        ->assertSet('enabled', false)
        ->assertSet('awaitingContinueAfterSetup', false);
});

test('regenerate recovery codes is a no op once the pending user no longer exists', function () {
    componentWithADeletedPendingUser()->call('regenerateRecoveryCodes')->assertSet('recoveryCodes', []);
});

test('revoke trusted device is a no op for an unauthenticated pending setup user', function () {
    $user = $this->createUser();
    TwoFactorPlugin::get()->startPendingTwoFactorSetup($user, remember: true);

    Livewire::test(TwoFactorSetup::class)
        ->assertOk()
        ->call('revokeTrustedDevice', 1)
        ->assertSet('trustedDevices', []);
});

test('revoke all trusted devices is a no op for an unauthenticated pending setup user', function () {
    $user = $this->createUser();
    TwoFactorPlugin::get()->startPendingTwoFactorSetup($user, remember: true);

    Livewire::test(TwoFactorSetup::class)
        ->assertOk()
        ->call('revokeAllTrustedDevices')
        ->assertSet('trustedDevices', []);
});

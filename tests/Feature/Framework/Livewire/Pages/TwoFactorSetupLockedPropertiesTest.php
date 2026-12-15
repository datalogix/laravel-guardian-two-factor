<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\Framework\Livewire\Pages;

use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\GuardianTwoFactor\Enums\TwoFactorMethod;
use Datalogix\GuardianTwoFactor\Framework\Livewire\Pages\TwoFactorSetup;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Livewire\Features\SupportLockedProperties\CannotUpdateLockedPropertyException;
use Livewire\Livewire;

use function Orchestra\Testbench\Pest\defineEnvironment;

pest()->group('livewire');

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [Fortress::make()->basic()->plugin(TwoFactorPlugin::make(method: TwoFactorMethod::Totp))]);
});

function loginUser(): void
{
    test()->actingAs(test()->createUser());
    Guardian::markPasswordConfirmed();
}

test('the browser cannot change the state of the page', function (string $property, mixed $value) {
    loginUser();

    $this->expectException(CannotUpdateLockedPropertyException::class);
    $this->expectExceptionMessage("[{$property}]");

    Livewire::test(TwoFactorSetup::class)->set($property, $value);
})->with([
    'method' => ['method', 'sms'],
    'enabled' => ['enabled', true],
    'secretUnreadable' => ['secretUnreadable', true],
    'pending' => ['pending', true],
    'secret' => ['secret', 'JBSWY3DPEHPK3PXP'],
    'uri' => ['uri', 'otpauth://totp/x'],
    'qrSvg' => ['qrSvg', '<svg></svg>'],
    'canManageRecoveryCodes' => ['canManageRecoveryCodes', true],
    'recoveryCodesCount' => ['recoveryCodesCount', 99],
    'recoveryCodes' => ['recoveryCodes', ['forged']],
    'trustedDevices' => ['trustedDevices', [['id' => 1]]],
    'awaitingContinueAfterSetup' => ['awaitingContinueAfterSetup', true],
]);

test('a method the fortress did not configure cannot be chosen', function () {
    loginUser();

    try {
        Livewire::test(TwoFactorSetup::class)->set('method', 'sms')->call('prepare');
        $this->fail('The browser changed a locked property.');
    } catch (CannotUpdateLockedPropertyException) {
        expect(TwoFactorPlugin::get()->getTwoFactorSetupSession())->toBeNull();
    }
});

test('the code is still the users to type', function () {
    loginUser();

    Livewire::test(TwoFactorSetup::class)->set('code', '123456')->assertSet('code', '123456');
});

test('the server still updates the locked state', function () {
    loginUser();

    Livewire::test(TwoFactorSetup::class)
        ->call('prepare')
        ->assertSet('method', TwoFactorMethod::Totp)
        ->assertNotSet('secret', null);
});

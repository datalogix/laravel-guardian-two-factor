<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\Framework\Livewire\Pages;

use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\GuardianTwoFactor\Framework\Livewire\Pages\TwoFactorSetup;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TrustedDevices;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TwoFactorUser;
use Datalogix\GuardianTwoFactor\Tests\Concerns\LogsInForTheLivewireSetup;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Support\Facades\DB;
use Livewire\Livewire;
use PragmaRX\Google2FA\Google2FA;

use function Orchestra\Testbench\Pest\defineEnvironment;

uses(LogsInForTheLivewireSetup::class);

pest()->group('livewire');

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [Fortress::make()->basic()->plugin(TwoFactorPlugin::make(rememberOnDevice: true))]);
});

it('renders for authenticated users', function () {
    $this->authenticatedUserWithConfirmedPassword();

    Livewire::test(TwoFactorSetup::class)->assertOk();
});

test('prepare generates a pending secret', function () {
    $this->authenticatedUserWithConfirmedPassword();

    Livewire::test(TwoFactorSetup::class)
        ->call('prepare')
        ->assertSet('enabled', false)
        ->assertSet('pending', true)
        ->assertNotSet('secret', null);
});

test('enable activates two-factor and shows recovery codes', function () {
    $user = $this->authenticatedUserWithConfirmedPassword();

    $component = Livewire::test(TwoFactorSetup::class)->call('prepare');
    $secret = $component->get('secret');
    $code = app(Google2FA::class)->getCurrentOtp($secret);

    $component->set('code', $code)->call('enable');

    expect($component->get('enabled'))->toBeTrue();
    expect($component->get('recoveryCodes'))->toHaveCount(8);

    $fortress = Guardian::getCurrentOrDefaultFortress();
    expect(app(TwoFactorUser::class)->hasTwoFactorEnabled($user->fresh(), $fortress))->toBeTrue();
});

test('enable fails with an invalid code', function () {
    $this->authenticatedUserWithConfirmedPassword();

    Livewire::test(TwoFactorSetup::class)
        ->call('prepare')
        ->set('code', '000000')
        ->call('enable')
        ->assertHasErrors('code');
});

test('disable deactivates two-factor', function () {
    $user = $this->authenticatedUserWithConfirmedPassword();

    $component = Livewire::test(TwoFactorSetup::class)->call('prepare');
    $code = app(Google2FA::class)->getCurrentOtp($component->get('secret'));
    $component->set('code', $code)->call('enable');

    $component->call('disable');

    expect($component->get('enabled'))->toBeFalse();

    $fortress = Guardian::getCurrentOrDefaultFortress();
    expect(app(TwoFactorUser::class)->hasTwoFactorEnabled($user->fresh(), $fortress))->toBeFalse();
});

test('regenerate recovery codes returns a fresh set', function () {
    $this->authenticatedUserWithConfirmedPassword();

    $component = Livewire::test(TwoFactorSetup::class)->call('prepare');
    $code = app(Google2FA::class)->getCurrentOtp($component->get('secret'));
    $component->set('code', $code)->call('enable');

    $firstCodes = $component->get('recoveryCodes');

    $component->call('regenerateRecoveryCodes');

    expect($component->get('recoveryCodes'))->not->toBe($firstCodes);
    expect($component->get('recoveryCodes'))->toHaveCount(8);
});

test('revoke trusted device removes it from the list', function () {
    $user = $this->authenticatedUserWithConfirmedPassword();

    $component = Livewire::test(TwoFactorSetup::class)->call('prepare');
    $code = app(Google2FA::class)->getCurrentOtp($component->get('secret'));
    $component->set('code', $code)->call('enable');

    $fortress = Guardian::getCurrentOrDefaultFortress();
    $issued = (new TrustedDevices)->issue($fortress, $user->fresh(), 30);

    $component->call('revokeTrustedDevice', $issued['id']);

    $this->assertDatabaseHas('guardian_two_factor_trusted_devices', ['id' => $issued['id']]);
    expect(DB::table('guardian_two_factor_trusted_devices')->where('id', $issued['id'])->value('revoked_at'))->not->toBeNull();
});

test('revoke all trusted devices clears them', function () {
    $user = $this->authenticatedUserWithConfirmedPassword();

    $component = Livewire::test(TwoFactorSetup::class)->call('prepare');
    $code = app(Google2FA::class)->getCurrentOtp($component->get('secret'));
    $component->set('code', $code)->call('enable');

    $fortress = Guardian::getCurrentOrDefaultFortress();
    $trustedDevices = new TrustedDevices;
    $trustedDevices->issue($fortress, $user->fresh(), 30);
    $trustedDevices->issue($fortress, $user->fresh(), 30);

    $component->call('revokeAllTrustedDevices');

    expect($trustedDevices->list($fortress, $user->fresh()))->toHaveCount(0);
});

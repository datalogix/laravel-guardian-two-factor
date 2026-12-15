<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\Framework\Livewire\Pages;

use Datalogix\Guardian\Fortress;
use Datalogix\GuardianTwoFactor\Actions\PrepareTwoFactorSetup;
use Datalogix\GuardianTwoFactor\Enums\TwoFactorMethod;
use Datalogix\GuardianTwoFactor\Framework\Livewire\Pages\TwoFactorSetup;
use Datalogix\GuardianTwoFactor\Tests\Concerns\LogsInToMountTheSetup;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Support\Facades\Notification;
use Livewire\Livewire;

use function Orchestra\Testbench\Pest\defineEnvironment;

uses(LogsInToMountTheSetup::class);

pest()->group('livewire');

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [Fortress::make()->basic()->plugin(TwoFactorPlugin::make(method: TwoFactorMethod::Email))]);
});

test('remounting with a pending email setup restores its state without the secret or a QR code', function () {
    Notification::fake();

    app(PrepareTwoFactorSetup::class)($this->loginUser(), TwoFactorMethod::Email);

    $component = Livewire::test(TwoFactorSetup::class)->assertOk();

    expect($component->get('enabled'))->toBeFalse();
    expect($component->get('method'))->toBe(TwoFactorMethod::Email);
    expect($component->get('pending'))->toBeTrue();
    expect($component->get('secret'))->toBeNull();
    expect($component->get('qrSvg'))->toBeNull();
    expect($component->get('uri'))->toBeNull();
});

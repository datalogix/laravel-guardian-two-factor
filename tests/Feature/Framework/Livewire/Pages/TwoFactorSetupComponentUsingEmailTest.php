<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\Framework\Livewire\Pages;

use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\GuardianTwoFactor\Enums\TwoFactorMethod;
use Datalogix\GuardianTwoFactor\Framework\Livewire\Pages\TwoFactorSetup;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TwoFactorUser;
use Datalogix\GuardianTwoFactor\Tests\Concerns\LogsInForTheLivewireSetup;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Support\Facades\Notification;
use Livewire\Livewire;

use function Orchestra\Testbench\Pest\defineEnvironment;

uses(LogsInForTheLivewireSetup::class);

pest()->group('livewire');

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [Fortress::make()->basic()->plugin(TwoFactorPlugin::make(method: TwoFactorMethod::Email))]);
});

test('an email setup keeps its secret on the server', function () {
    Notification::fake();
    $user = $this->authenticatedUserWithConfirmedPassword();

    $component = Livewire::test(TwoFactorSetup::class)
        ->call('prepare')
        ->assertSet('pending', true)
        ->assertSet('secret', null)
        ->assertSet('uri', null)
        ->assertSet('qrSvg', null);

    $component->set('code', $this->lastDeliveredCode())->call('enable')->assertSet('pending', false);

    expect(app(TwoFactorUser::class)->hasTwoFactorEnabled($user->fresh(), Guardian::getCurrentOrDefaultFortress()))->toBeTrue();
});

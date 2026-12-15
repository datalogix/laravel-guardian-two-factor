<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\Framework\Inertia;

use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\GuardianTwoFactor\Enums\TwoFactorMethod;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TwoFactorUser;
use Datalogix\GuardianTwoFactor\Tests\Concerns\LogsInForTheInertiaSetup;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Support\Facades\Notification;

use function Orchestra\Testbench\Pest\defineEnvironment;

uses(LogsInForTheInertiaSetup::class);

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [Fortress::make()->inertia()->basic()->plugin(TwoFactorPlugin::make(method: TwoFactorMethod::Email))]);
});

test('an email setup keeps its secret on the server', function () {
    Notification::fake();
    $user = $this->loginUser();

    $this->inertiaPost('/two-factor/setup/prepare')->assertRedirect();

    $this->assertInertiaPage($this->inertiaGet('/two-factor/setup'), 'Guardian/TwoFactorSetup', [
        'enabled' => false,
        'pending' => true,
        'method' => 'email',
        'secret' => null,
        'uri' => null,
        'qrSvg' => null,
    ]);

    $this->inertiaPost('/two-factor/setup/enable', ['code' => $this->lastDeliveredCode()])->assertRedirect();

    expect(app(TwoFactorUser::class)->hasTwoFactorEnabled($user->fresh(), Guardian::getCurrentOrDefaultFortress()))->toBeTrue();
});

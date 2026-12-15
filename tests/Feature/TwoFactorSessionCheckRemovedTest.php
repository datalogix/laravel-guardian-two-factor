<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature;

use Datalogix\Guardian\Actions\Login;
use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;

use function Orchestra\Testbench\Pest\defineEnvironment;

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [Fortress::make()->basic()->plugin(TwoFactorPlugin::make())->withoutSessionCheck('two-factor')]);
});

test('its session check can be removed', function () {
    app(Login::class)(['identifier' => $this->createUser()->email, 'password' => 'password']);

    expect(Guardian::getSessionChecks())->toBe([]);
    expect(session()->has(TwoFactorPlugin::get()->getTwoFactorFingerprintSessionKey()))->toBeFalse();
});

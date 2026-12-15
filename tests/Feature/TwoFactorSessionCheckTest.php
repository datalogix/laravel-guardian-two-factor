<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature;

use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;

use function Orchestra\Testbench\Pest\defineEnvironment;

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [Fortress::make()->basic()->plugin(TwoFactorPlugin::make())]);
});

test('the plugin adds its session check', function () {
    expect(array_keys(Guardian::getSessionChecks()))->toBe(['two-factor']);
});

test('alone its check still warns that nothing logs the open sessions out', function () {
    expect(Guardian::getLogoutWarnings())->toBe(['Nothing logs the open sessions out on their next request: they last until they expire.']);
});

test('with another check it warns of nothing', function () {
    Guardian::getCurrentOrDefaultFortress()->sessionCheck('other', fn (): bool => true);

    expect(Guardian::getLogoutWarnings())->toBe([]);
});

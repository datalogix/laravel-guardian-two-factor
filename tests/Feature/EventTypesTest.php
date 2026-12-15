<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature;

use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Support\Registries\EventTypes;
use Datalogix\GuardianTwoFactor\Enums\TwoFactorAccountEvent;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;

use function Orchestra\Testbench\Pest\defineEnvironment;

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [Fortress::make()->basic()->plugin(TwoFactorPlugin::make())]);
});

test('the two-factor account events are registered', function () {
    $types = app(EventTypes::class);

    expect($types->getAccountEvent('two_factor_recovery_code_used'))->toBe(TwoFactorAccountEvent::TwoFactorRecoveryCodeUsed);
    expect($types->accountEventFrom('two_factor_failures'))->toBe(TwoFactorAccountEvent::TwoFactorFailures);
    expect($types->getAccountEvent('plan_changed'))->toBeNull();
});

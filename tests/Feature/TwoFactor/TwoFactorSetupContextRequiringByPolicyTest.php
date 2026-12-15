<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\TwoFactor;

use Datalogix\Guardian\Fortress;
use Datalogix\GuardianTwoFactor\Tests\Concerns\ReadsTheSetupContext;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;

use function Orchestra\Testbench\Pest\defineEnvironment;

uses(ReadsTheSetupContext::class);

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [Fortress::make()->basic()->plugin(TwoFactorPlugin::make(requireWhen: fn ($user, $fortress, $isEnabled) => true))]);
});

test('two-factor cannot be disabled when the policy requires it', function () {
    $user = $this->loginWithConfirmedPassword();
    $this->enableTwoFactor($user);

    expect($this->context()->summary($user->fresh())['canDisable'])->toBeFalse();
});

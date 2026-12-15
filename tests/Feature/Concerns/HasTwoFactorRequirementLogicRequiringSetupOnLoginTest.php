<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\Concerns;

use Datalogix\Guardian\Fortress;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Auth\Authenticatable;
use Illuminate\Contracts\Auth\Authenticatable as AuthenticatableContract;
use Illuminate\Database\Eloquent\Model;

use function Orchestra\Testbench\Pest\defineEnvironment;

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [Fortress::make()->basic()->plugin(TwoFactorPlugin::make(requireSetupOnLogin: true))]);
});

test('requires setup is false when the user cannot store a secret', function () {
    // No secret column and no storage contracts.
    $user = new class extends Model implements AuthenticatableContract
    {
        use Authenticatable;

        protected $table = 'guardian_two_factor_trusted_devices';

        protected $guarded = [];
    };

    expect(TwoFactorPlugin::get()->requiresTwoFactorSetup($user))->toBeFalse();
});

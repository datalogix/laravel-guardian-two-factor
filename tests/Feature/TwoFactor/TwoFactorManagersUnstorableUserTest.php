<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\TwoFactor;

use Datalogix\Guardian\Fortress;
use Datalogix\GuardianTwoFactor\Exceptions\TwoFactorSetupException;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\Totp;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TwoFactorLifecycleManager;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TwoFactorSetupManager;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Database\Eloquent\Model;
use PragmaRX\Google2FA\Google2FA;

use function Orchestra\Testbench\Pest\defineEnvironment;

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [Fortress::make()->basic()->plugin(TwoFactorPlugin::make())]);
});

function unstorableUser(): Model
{
    return new class extends Model
    {
        protected $table = 'guardian_two_factor_trusted_devices';

        protected $guarded = [];
    };
}

test('regenerate recovery codes returns empty when they cannot be stored', function () {
    $codes = app(TwoFactorLifecycleManager::class)->regenerateRecoveryCodes(unstorableUser());

    expect($codes)->toBe([]);
});

test('enable from pending setup throws when the secret cannot be stored', function () {
    $secret = app(Totp::class)->generateSecret();
    TwoFactorPlugin::get()->startTwoFactorSetup($secret);
    $code = app(Google2FA::class)->getCurrentOtp($secret);

    $this->expectException(TwoFactorSetupException::class);
    $this->expectExceptionMessage(TwoFactorSetupException::unableToStoreSecret()->getMessage());

    try {
        app(TwoFactorSetupManager::class)->enableFromPendingSetup(unstorableUser(), $code);
    } finally {
        expect(TwoFactorPlugin::get()->getTwoFactorSetupSession())->toBeNull();
    }
});

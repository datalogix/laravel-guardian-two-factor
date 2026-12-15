<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\Auth;

use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TrustedDevices;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Support\Facades\DB;

use function Orchestra\Testbench\Pest\defineEnvironment;

defineEnvironment(function ($app) {
    $app['config']->set('guardian.forget_deleted_users', false);

    $this->withFortresses(fn (): array => [Fortress::make()->basic()->plugin(TwoFactorPlugin::make(rememberOnDevice: true))]);
});

it('forgets nothing about a deleted user when the config turns it off', function () {
    $user = $this->createUser();
    app(TrustedDevices::class)->issue(Guardian::getCurrentOrDefaultFortress(), $user);

    $user->delete();

    expect(DB::table('guardian_two_factor_trusted_devices')->where('authenticatable_id', (string) $user->getKey())->count())->toBe(1);
});

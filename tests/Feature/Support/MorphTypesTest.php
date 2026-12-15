<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\Support;

use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\Guardian\Testing\Fixtures\User;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TrustedDevices;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Database\Eloquent\Relations\Relation;
use Illuminate\Support\Facades\DB;

use function Orchestra\Testbench\Pest\defineEnvironment;

// An application that adds a morph map after Guardian kept rows under the class name.

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [Fortress::make()->basic()->plugin(TwoFactorPlugin::make(rememberOnDevice: true))]);
});

afterEach(function () {
    Relation::morphMap([], merge: false);
});

function aliasTheUser(): void
{
    Relation::morphMap(['user' => User::class]);
}

test('new rows keep the morph alias', function () {
    aliasTheUser();
    $user = $this->createUser();

    app(TrustedDevices::class)->issue(Guardian::getCurrentOrDefaultFortress(), $user);

    expect(DB::table('guardian_two_factor_trusted_devices')->value('authenticatable_type'))->toBe('user');
});

test('rows kept under the class name still count', function () {
    $user = $this->createUser();
    $fortress = Guardian::getCurrentOrDefaultFortress();
    $device = app(TrustedDevices::class)->issue($fortress, $user);

    aliasTheUser();

    expect(app(TrustedDevices::class)->touchIfValid($fortress, $user, $device['id'], $device['token']))->toBeTrue();
});

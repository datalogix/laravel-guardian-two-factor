<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\Auth;

use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TrustedDevices;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Support\Facades\DB;

use function Orchestra\Testbench\Pest\defineEnvironment;

const TABLES = ['guardian_two_factor_trusted_devices'];

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [Fortress::make()->basic()->plugin(TwoFactorPlugin::make(rememberOnDevice: true))]);
});

function keptAbout($user): void
{
    app(TrustedDevices::class)->issue(Guardian::getCurrentOrDefaultFortress(), $user);
}

function rowsOf($user): array
{
    return collect(TABLES)
        ->mapWithKeys(fn ($table) => [$table => DB::table($table)->where('authenticatable_id', (string) $user->getKey())->count()])
        ->all();
}

test('forget user deletes what Guardian keeps about the user only', function () {
    $user = $this->createUser();
    $other = $this->createUser();
    keptAbout($user);
    keptAbout($other);

    Guardian::forgetUser($user);

    expect(rowsOf($user))->toBe(array_fill_keys(TABLES, 0));
    expect(rowsOf($other))->toBe(array_fill_keys(TABLES, 1));
});

test('deleting the user forgets it', function () {
    $user = $this->createUser();
    keptAbout($user);

    $user->delete();

    expect(rowsOf($user))->toBe(array_fill_keys(TABLES, 0));
});

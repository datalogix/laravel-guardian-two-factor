<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\Auth;

use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\Guardian\Testing\Fixtures\SoftDeletingUser;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TrustedDevices;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Schema;

use function Orchestra\Testbench\Pest\defineEnvironment;

defineEnvironment(function ($app) {
    $app['config']->set('auth.providers.users.model', SoftDeletingUser::class);

    $this->withFortresses(fn (): array => [Fortress::make()->basic()->plugin(TwoFactorPlugin::make(rememberOnDevice: true))]);
});

beforeEach(function () {
    Schema::table('users', fn (Blueprint $table) => $table->softDeletes());
});

function userWithEverythingKept(): SoftDeletingUser
{
    $user = SoftDeletingUser::create(['name' => 'Jane', 'email' => 'jane@example.com', 'password' => Hash::make('secret')]);

    app(TrustedDevices::class)->issue(Guardian::getCurrentOrDefaultFortress(), $user);

    return $user;
}

function rowsIn(string $table): int
{
    return DB::table($table)->count();
}

test('a soft deleted user keeps its trusted devices revoked', function () {
    $user = userWithEverythingKept();

    $user->delete();

    expect(rowsIn('guardian_two_factor_trusted_devices'))->toBe(1);
    expect(DB::table('guardian_two_factor_trusted_devices')->value('revoked_at'))->not->toBeNull();
    expect(app(TrustedDevices::class)->list(Guardian::getCurrentOrDefaultFortress(), $user))->toBe([]);
});

test('a force deleted user is forgotten', function () {
    $user = userWithEverythingKept();

    $user->forceDelete();

    expect(rowsIn('guardian_two_factor_trusted_devices'))->toBe(0);
});

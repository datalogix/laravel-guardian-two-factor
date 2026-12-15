<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\TwoFactor;

use Datalogix\Guardian\Fortress;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TrustedDevices;
use Datalogix\GuardianTwoFactor\Tests\Concerns\ReadsTheCurrentFortress;
use Illuminate\Support\Facades\DB;

uses(ReadsTheCurrentFortress::class);

beforeEach(function () {
    $this->trustedDevices = new TrustedDevices;
});

test('is available when the table exists', function () {
    expect($this->trustedDevices->isAvailable())->toBeTrue();
});

test('issue without a name falls back to guessing the device', function () {
    // Testbench's default User-Agent names nothing; cleared to test a missing header.
    $this->app['request']->headers->remove('User-Agent');

    $issued = $this->trustedDevices->issue($this->fortress(), $this->createUser(), 30);

    $this->assertDatabaseHas('guardian_two_factor_trusted_devices', ['id' => $issued['id'], 'name' => null]);
});

test('issue without a name guesses a recognizable device', function () {
    $this->app['request']->headers->set(
        'User-Agent',
        'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36'
    );

    $issued = $this->trustedDevices->issue($this->fortress(), $this->createUser(), 30);

    $this->assertDatabaseHas('guardian_two_factor_trusted_devices', ['id' => $issued['id'], 'name' => 'Chrome on Windows']);
});

test('issue without a name names the device after its browser and platform', function (string $userAgent, string $name) {
    $this->app['request']->headers->set('User-Agent', $userAgent);

    $issued = $this->trustedDevices->issue($this->fortress(), $this->createUser(), 30);

    $this->assertDatabaseHas('guardian_two_factor_trusted_devices', ['id' => $issued['id'], 'name' => $name]);
})->with([
    'Edge on Windows' => ['Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36 Edg/120.0', 'Edge on Windows'],
    'Opera on Linux' => ['Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36 OPR/106.0', 'Opera on Linux'],
    'Chrome on iOS' => ['Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/120.0 Mobile/15E148 Safari/604.1', 'Chrome on iOS'],
    'Firefox on Android' => ['Mozilla/5.0 (Android 14; Mobile; rv:121.0) Gecko/121.0 Firefox/121.0', 'Firefox on Android'],
    'Safari on iPadOS' => ['Mozilla/5.0 (iPad; CPU OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1', 'Safari on iPadOS'],
    'Safari on macOS' => ['Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15', 'Safari on macOS'],
    'only the browser' => ['Mozilla/5.0 (X11; FreeBSD amd64; rv:121.0) Gecko/20100101 Firefox/121.0', 'Firefox'],
    'only the platform' => ['SomeBot/1.0 (Windows NT 10.0)', 'Windows'],
]);

test('issue without a name leaves it empty for an unrecognizable device', function () {
    // Testbench's default User-Agent names no browser or platform.
    $issued = $this->trustedDevices->issue($this->fortress(), $this->createUser(), 30);

    $this->assertDatabaseHas('guardian_two_factor_trusted_devices', ['id' => $issued['id'], 'name' => null]);
});

test('touch if valid returns false for an unknown device ID', function () {
    $user = $this->createUser();

    expect($this->trustedDevices->touchIfValid($this->fortress(), $user, 999999, 'any-token'))->toBeFalse();
});

test('issue creates a device and returns its token', function () {
    $user = $this->createUser();

    $issued = $this->trustedDevices->issue($this->fortress(), $user, 30, 'My Device');

    expect($issued)->toBeArray();
    expect($issued)->toHaveKey('id');
    expect($issued)->toHaveKey('token');
    $this->assertDatabaseHas('guardian_two_factor_trusted_devices', [
        'id' => $issued['id'],
        'name' => 'My Device',
        'authenticatable_id' => (string) $user->id,
    ]);
});

test('touch if valid accepts the correct token', function () {
    $user = $this->createUser();
    $issued = $this->trustedDevices->issue($this->fortress(), $user, 30);

    expect($this->trustedDevices->touchIfValid($this->fortress(), $user, $issued['id'], $issued['token']))->toBeTrue();
});

test('touch if valid rejects a wrong token', function () {
    $user = $this->createUser();
    $issued = $this->trustedDevices->issue($this->fortress(), $user, 30);

    expect($this->trustedDevices->touchIfValid($this->fortress(), $user, $issued['id'], 'wrong-token'))->toBeFalse();
});

test('touch if valid rejects an expired device and revokes it', function () {
    $user = $this->createUser();
    $issued = $this->trustedDevices->issue($this->fortress(), $user, 30);

    DB::table('guardian_two_factor_trusted_devices')
        ->where('id', $issued['id'])
        ->update(['expires_at' => now()->subDay()]);

    expect($this->trustedDevices->touchIfValid($this->fortress(), $user, $issued['id'], $issued['token']))->toBeFalse();

    $revokedAt = DB::table('guardian_two_factor_trusted_devices')
        ->where('id', $issued['id'])
        ->value('revoked_at');

    expect($revokedAt)->not->toBeNull();
});

test('list returns only active devices for the user', function () {
    $user = $this->createUser();
    $otherUser = $this->createUser();

    $active = $this->trustedDevices->issue($this->fortress(), $user, 30, 'Active');
    $this->trustedDevices->issue($this->fortress(), $otherUser, 30, 'Someone else');

    $devices = $this->trustedDevices->list($this->fortress(), $user);

    expect($devices)->toHaveCount(1);
    expect($devices[0]['name'])->toBe('Active');
    expect($devices[0]['id'])->toBe($active['id']);
});

test('list excludes revoked devices', function () {
    $user = $this->createUser();
    $issued = $this->trustedDevices->issue($this->fortress(), $user, 30);

    $this->trustedDevices->revoke($issued['id'], $this->fortress(), $user);

    expect($this->trustedDevices->list($this->fortress(), $user))->toHaveCount(0);
});

test('revoke returns false for an unknown device', function () {
    $user = $this->createUser();

    expect($this->trustedDevices->revoke(999999, $this->fortress(), $user))->toBeFalse();
});

test('revoke all revokes every device for the user', function () {
    $user = $this->createUser();
    $this->trustedDevices->issue($this->fortress(), $user, 30);
    $this->trustedDevices->issue($this->fortress(), $user, 30);

    $count = $this->trustedDevices->revokeAll($this->fortress(), $user);

    expect($count)->toBe(2);
    expect($this->trustedDevices->list($this->fortress(), $user))->toHaveCount(0);
});

test('prune deletes expired and long revoked devices', function () {
    $user = $this->createUser();

    $expired = $this->trustedDevices->issue($this->fortress(), $user, 30);
    DB::table('guardian_two_factor_trusted_devices')
        ->where('id', $expired['id'])
        ->update(['expires_at' => now()->subDay()]);

    $recentlyRevoked = $this->trustedDevices->issue($this->fortress(), $user, 30);
    $this->trustedDevices->revoke($recentlyRevoked['id'], $this->fortress(), $user);

    $longRevoked = $this->trustedDevices->issue($this->fortress(), $user, 30);
    DB::table('guardian_two_factor_trusted_devices')
        ->where('id', $longRevoked['id'])
        ->update(['revoked_at' => now()->subDays(60)]);

    $deleted = $this->trustedDevices->prune(30);

    expect($deleted)->toBe(2);
    $this->assertDatabaseHas('guardian_two_factor_trusted_devices', ['id' => $recentlyRevoked['id']]);
    $this->assertDatabaseMissing('guardian_two_factor_trusted_devices', ['id' => $expired['id']]);
    $this->assertDatabaseMissing('guardian_two_factor_trusted_devices', ['id' => $longRevoked['id']]);
});

test('revoke everywhere revokes the devices of the user in every fortress', function () {
    $user = $this->createUser();
    $other = $this->createUser();
    $admin = Fortress::make()->admin();
    $this->trustedDevices->issue($this->fortress(), $user, 30);
    $this->trustedDevices->issue($admin, $user, 30);
    $this->trustedDevices->issue($this->fortress(), $other, 30);

    expect($this->trustedDevices->revokeEverywhere($user))->toBe(2);
    expect($this->trustedDevices->list($admin, $user))->toHaveCount(0);
    expect($this->trustedDevices->list($this->fortress(), $other))->toHaveCount(1);
});

<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\TwoFactor;

use Datalogix\GuardianTwoFactor\Events\AllTwoFactorTrustedDevicesRevoked;
use Datalogix\GuardianTwoFactor\Events\TwoFactorTrustedDeviceRemembered;
use Datalogix\GuardianTwoFactor\Events\TwoFactorTrustedDeviceRevoked;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TwoFactorTrustedDeviceManager;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TwoFactorUser;
use Datalogix\GuardianTwoFactor\Tests\Concerns\ReadsTheCurrentFortress;
use Datalogix\GuardianTwoFactor\Tests\Fixtures\NonModelTwoFactorUser;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Cookie;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Schema;

uses(ReadsTheCurrentFortress::class);

beforeEach(function () {
    $this->manager = app(TwoFactorTrustedDeviceManager::class);
});

function userWithTwoFactor()
{
    $user = test()->createUser();
    app(TwoFactorUser::class)->saveTwoFactorSecret($user, test()->fortress(), 'a-secret');

    return $user;
}

function rememberDevice(object $user): int
{
    test()->manager->remember(test()->fortress(), $user, enabled: true, days: 30, cookieName: 'remember_2fa');

    return (int) explode('|', app('cookie')->queued('remember_2fa')->getValue())[0];
}

test('remember does nothing when disabled', function () {
    $user = $this->createUser();

    $this->manager->remember($this->fortress(), $user, enabled: false, days: 30, cookieName: 'remember_2fa');

    expect(app('cookie')->getQueuedCookies())->toBeEmpty();
});

test('remember marks the cookie secure like the session', function (?bool $sessionSecure, string $url, bool $secure) {
    config(['session.secure' => $sessionSecure]);
    $this->app->instance('request', Request::create($url));

    $user = $this->createUser();
    app(TwoFactorUser::class)->saveTwoFactorSecret($user, $this->fortress(), 'a-secret');

    $this->manager->remember($this->fortress(), $user, enabled: true, days: 30, cookieName: 'remember_2fa');

    expect(app('cookie')->queued('remember_2fa')->isSecure())->toBe($secure);
})->with([
    'forced on by the session config' => [true, 'http://localhost', true],
    'forced off by the session config' => [false, 'https://localhost', false],
    'following an https request' => [null, 'https://localhost', true],
    'following an http request' => [null, 'http://localhost', false],
]);

test('remember gives the cookie the same site of the session', function (string $sameSite) {
    // The cookie jar takes its defaults from the session config when it is built.
    config(['session.same_site' => $sameSite]);
    $this->app->forgetInstance('cookie');
    Cookie::clearResolvedInstance('cookie');

    $user = $this->createUser();
    app(TwoFactorUser::class)->saveTwoFactorSecret($user, $this->fortress(), 'a-secret');

    $this->manager->remember($this->fortress(), $user, enabled: true, days: 30, cookieName: 'remember_2fa');

    expect(app('cookie')->queued('remember_2fa')->getSameSite())->toBe($sameSite);
})->with([
    'lax' => ['lax'],
    'strict' => ['strict'],
]);

test('remember does nothing without a two-factor secret', function () {
    $user = $this->createUser();

    $this->manager->remember($this->fortress(), $user, enabled: true, days: 30, cookieName: 'remember_2fa');

    expect(app('cookie')->getQueuedCookies())->toBeEmpty();
});

test('remember does nothing when the trusted devices table is unavailable', function () {
    $user = $this->createUser();
    app(TwoFactorUser::class)->saveTwoFactorSecret($user, $this->fortress(), 'a-secret');

    Schema::dropIfExists('guardian_two_factor_trusted_devices');

    $this->manager->remember($this->fortress(), $user->fresh(), enabled: true, days: 30, cookieName: 'remember_2fa');

    expect(app('cookie')->getQueuedCookies())->toBeEmpty();
});

test('should skip challenge forgets a malformed cookie', function () {
    $user = $this->createUser();
    $this->app['request']->cookies->set('remember_2fa', 'malformed-without-a-pipe');

    expect($this->manager->shouldSkipChallenge($this->fortress(), $user, true, 'remember_2fa'))->toBeFalse();
});

test('should skip challenge forgets a cookie with a non digit device ID', function () {
    $user = $this->createUser();
    $this->app['request']->cookies->set('remember_2fa', 'not-a-number|some-token');

    expect($this->manager->shouldSkipChallenge($this->fortress(), $user, true, 'remember_2fa'))->toBeFalse();
});

test('should skip challenge forgets a cookie with a blank token', function () {
    $user = $this->createUser();
    $this->app['request']->cookies->set('remember_2fa', '123|');

    expect($this->manager->shouldSkipChallenge($this->fortress(), $user, true, 'remember_2fa'))->toBeFalse();
});

test('should skip challenge keeps the cookie of another user of the browser', function () {
    $user = userWithTwoFactor();
    rememberDevice($user);
    $cookie = app('cookie')->queued('remember_2fa')->getValue();
    app('cookie')->flushQueuedCookies();
    $this->app['request']->cookies->set('remember_2fa', $cookie);

    expect($this->manager->shouldSkipChallenge($this->fortress(), $this->createUser(), true, 'remember_2fa'))->toBeFalse();
    expect(app('cookie')->getQueuedCookies())->toBeEmpty();
    expect($this->manager->shouldSkipChallenge($this->fortress(), $user, true, 'remember_2fa'))->toBeTrue();
});

test('remembering a device announces it', function () {
    Event::fake([TwoFactorTrustedDeviceRemembered::class]);
    $user = userWithTwoFactor();

    $deviceId = rememberDevice($user);

    Event::assertDispatched(TwoFactorTrustedDeviceRemembered::class, fn ($event) => $event->user->is($user) && $event->deviceId === $deviceId);
});

test('revoking a device announces which one', function () {
    Event::fake([TwoFactorTrustedDeviceRevoked::class]);
    $user = userWithTwoFactor();
    $deviceId = rememberDevice($user);

    expect($this->manager->revoke($this->fortress(), $user, $deviceId + 1))->toBeFalse();
    Event::assertNotDispatched(TwoFactorTrustedDeviceRevoked::class);

    expect($this->manager->revoke($this->fortress(), $user, $deviceId))->toBeTrue();
    Event::assertDispatched(TwoFactorTrustedDeviceRevoked::class, fn ($event) => $event->user->is($user) && $event->deviceId === $deviceId);
});

test('revoking every device announces how many', function () {
    Event::fake([AllTwoFactorTrustedDevicesRevoked::class]);
    $user = userWithTwoFactor();
    rememberDevice($user);
    rememberDevice($user);

    expect($this->manager->revokeAll($this->fortress(), $user))->toBe(2);
    Event::assertDispatchedTimes(AllTwoFactorTrustedDevicesRevoked::class, 1);
    Event::assertDispatched(AllTwoFactorTrustedDevicesRevoked::class, fn ($event) => $event->user->is($user) && $event->count === 2);

    expect($this->manager->revokeAll($this->fortress(), $user))->toBe(0);
    Event::assertDispatchedTimes(AllTwoFactorTrustedDevicesRevoked::class, 1);
});

test('a user that is not an eloquent model can have trusted devices', function () {
    // The events carry Eloquent users, so there is none for such a user.
    Event::fake([TwoFactorTrustedDeviceRemembered::class, TwoFactorTrustedDeviceRevoked::class, AllTwoFactorTrustedDevicesRevoked::class]);
    $user = new NonModelTwoFactorUser;

    $deviceId = rememberDevice($user);
    rememberDevice($user);

    expect($this->manager->revoke($this->fortress(), $user, $deviceId))->toBeTrue();
    expect($this->manager->revokeAll($this->fortress(), $user))->toBe(1);
    Event::assertNothingDispatched();
});

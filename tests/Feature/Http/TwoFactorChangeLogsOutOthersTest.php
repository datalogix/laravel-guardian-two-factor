<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\Http;

use Datalogix\Guardian\Actions\Login;
use Datalogix\Guardian\Events\RevokingAccess;
use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\GuardianTwoFactor\Actions\DisableTwoFactor;
use Datalogix\GuardianTwoFactor\Actions\EnableTwoFactor;
use Datalogix\GuardianTwoFactor\Actions\PrepareTwoFactorSetup;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TwoFactorUser;
use Datalogix\GuardianTwoFactor\Tests\Concerns\SwitchesBrowsers;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Support\Arr;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use PragmaRX\Google2FA\Google2FA;

use function Orchestra\Testbench\Pest\defineEnvironment;

uses(SwitchesBrowsers::class);

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [Fortress::make()->basic()->plugin(TwoFactorPlugin::make())]);
});

/**
 * Logs in like an attacker, with the password and "remember me": returns the session and cookie they keep.
 */
function loginElsewhere($user): array
{
    app(Login::class)(['identifier' => $user->email, 'password' => 'secret123'], remember: true);

    return [session()->all(), app('cookie')->queued(Guardian::auth()->getRecallerName())->getValue()];
}

function enableTwoFactor($user): void
{
    $setup = app(PrepareTwoFactorSetup::class)($user->fresh());
    app(EnableTwoFactor::class)($user->fresh(), ['code' => app(Google2FA::class)->getCurrentOtp($setup['secret'])]);
}

test('a remember me cookie from before enabling two-factor logs in no more', function () {
    $user = $this->user();
    [, $cookie] = loginElsewhere($user);

    $this->asTheOwner($user);
    enableTwoFactor($user);

    $this->newBrowser();
    $this->visitAProtectedPage([Guardian::auth()->getRecallerName() => $cookie])
        ->assertRedirect(Guardian::getLoginFeature()->getUrl());
    $this->assertGuest();
});

test('a session opened before enabling two-factor is logged out', function () {
    $user = $this->user();
    // No request of that session between logging in and the change.
    [$session] = loginElsewhere($user);

    $this->asTheOwner($user);
    enableTwoFactor($user);

    $this->newBrowser($session);
    $this->visitAProtectedPage()->assertRedirect(Guardian::getLoginFeature()->getUrl());
    $this->assertGuest();
});

test('a session opened before disabling two-factor stays logged in', function () {
    $user = $this->user();
    $this->asTheOwner($user);
    enableTwoFactor($user);

    $this->newBrowser();
    Guardian::auth()->login($user->fresh());
    $this->visitAProtectedPage()->assertOk();
    $session = session()->all();

    $this->asTheOwner($user);
    app(DisableTwoFactor::class)($user->fresh());

    $this->newBrowser($session);
    $this->visitAProtectedPage()->assertOk();
    $this->visitAProtectedPage()->assertOk();
    $this->assertAuthenticatedAs($user->fresh());
});

test('a remember me cookie from before disabling two-factor still logs in', function () {
    $user = $this->user();
    $this->asTheOwner($user);
    enableTwoFactor($user);
    $token = $user->fresh()->getRememberToken();

    $this->asTheOwner($user);
    app(DisableTwoFactor::class)($user->fresh());

    expect($user->fresh()->getRememberToken())->toBe($token);
});

test('a session opened while two-factor was disabled is logged out once it is enabled again', function () {
    $user = $this->user();
    $this->asTheOwner($user);
    enableTwoFactor($user);
    $this->asTheOwner($user);
    app(DisableTwoFactor::class)($user->fresh());

    [$session] = loginElsewhere($user);
    $this->newBrowser($session);
    $this->visitAProtectedPage()->assertOk();
    $session = session()->all();

    $this->asTheOwner($user);
    enableTwoFactor($user);

    $this->newBrowser($session);
    $this->visitAProtectedPage()->assertRedirect(Guardian::getLoginFeature()->getUrl());
    $this->assertGuest();
});

test('a session that kept nothing yet is logged out once two-factor is enabled', function () {
    $user = $this->user();
    // Logged in before the state was kept, as sessions from an earlier version are.
    [$session] = loginElsewhere($user);
    Arr::forget($session, TwoFactorPlugin::for(Guardian::getDefaultFortress())->getTwoFactorFingerprintSessionKey());

    $this->newBrowser($session);
    $this->visitAProtectedPage()->assertOk();
    $session = session()->all();

    $this->asTheOwner($user);
    enableTwoFactor($user);

    $this->newBrowser($session);
    $this->visitAProtectedPage()->assertRedirect(Guardian::getLoginFeature()->getUrl());
});

test('the session that enabled two-factor stays logged in', function () {
    $user = $this->user();
    $this->asTheOwner($user);
    $this->visitAProtectedPage()->assertOk();

    enableTwoFactor($user);

    $this->visitAProtectedPage()->assertOk();
    $this->assertAuthenticatedAs($user->fresh());
});

test('enabling two-factor revokes the access of the other sessions only', function () {
    $revoked = [];
    Event::listen(RevokingAccess::class, function (RevokingAccess $event) use (&$revoked) {
        $revoked[] = [$event->user->getKey(), $event->everywhere];
    });
    $user = $this->user();
    $this->asTheOwner($user);

    enableTwoFactor($user);

    expect($revoked)->toBe([[$user->getKey(), false]]);
});

test('the state is kept per fortress not per guard', function () {
    $this->asTheOwner($this->user());

    $this->visitAProtectedPage()->assertOk();

    expect(session()->has(TwoFactorPlugin::for(Guardian::getDefaultFortress())->getTwoFactorFingerprintSessionKey()))->toBeTrue();
    expect(session()->has('guardian.'.Guardian::getGuard().'.two-factor.fingerprint'))->toBeFalse();
});

test('a secret that cannot be read does not log the session out by itself', function () {
    $user = $this->user();
    $this->asTheOwner($user);
    enableTwoFactor($user);
    DB::table('users')->where('id', $user->id)->update(['two_factor_secret' => 'not-encrypted-data']);

    // Logged in while the secret was already unreadable: it stays so on every request.
    $this->asTheOwner($user);
    foreach ([1, 2] as $request) {
        $this->app->forgetInstance(TwoFactorUser::class);
        $this->visitAProtectedPage()->assertOk();
    }
});

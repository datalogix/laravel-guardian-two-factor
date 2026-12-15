<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\TwoFactor;

use Datalogix\Guardian\Actions\Login;
use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\Guardian\Support\Flow\PostAuthenticationFlowResult;
use Datalogix\GuardianTwoFactor\Actions\ConfirmTwoFactorChallenge;
use Datalogix\GuardianTwoFactor\Actions\EnableTwoFactor;
use Datalogix\GuardianTwoFactor\Actions\PrepareTwoFactorSetup;
use Datalogix\GuardianTwoFactor\Events\TwoFactorTrustedDeviceRemembered;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Hash;
use PragmaRX\Google2FA\Google2FA;

use function Orchestra\Testbench\Pest\defineEnvironment;

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [Fortress::make()->basic()->plugin(TwoFactorPlugin::make(rememberOnDevice: true, rememberForDays: 30))]);
});

function enableTwoFactor(): array
{
    $user = test()->createUser(['password' => Hash::make('secret123')]);

    test()->actingAs($user);
    Guardian::markPasswordConfirmed();

    $setup = app(PrepareTwoFactorSetup::class)($user);
    $code = app(Google2FA::class)->getCurrentOtp($setup['secret']);
    app(EnableTwoFactor::class)($user, ['code' => $code]);

    app('auth')->guard()->logout();
    session()->flush();

    return [$user->fresh(), $setup['secret']];
}

test('confirming with remember device issues a trusted device cookie', function () {
    Event::fake([TwoFactorTrustedDeviceRemembered::class]);

    [$user, $secret] = enableTwoFactor();
    app(Login::class)(['identifier' => $user->email, 'password' => 'secret123']);

    $code = $this->nextOtp($secret);
    app(ConfirmTwoFactorChallenge::class)(['code' => $code, 'remember_device' => true]);

    $cookieNames = collect(app('cookie')->getQueuedCookies())->map->getName();
    expect($cookieNames->contains(fn ($name) => str_contains($name, 'remember_2fa')))->toBeTrue();

    Event::assertDispatched(TwoFactorTrustedDeviceRemembered::class);
    $this->assertDatabaseCount('guardian_two_factor_trusted_devices', 1);
});

test('a trusted device cookie skips the challenge on the next login', function () {
    [$user, $secret] = enableTwoFactor();
    app(Login::class)(['identifier' => $user->email, 'password' => 'secret123']);

    $code = $this->nextOtp($secret);
    app(ConfirmTwoFactorChallenge::class)(['code' => $code, 'remember_device' => true]);

    $queued = collect(app('cookie')->getQueuedCookies())->first(fn ($cookie) => str_contains($cookie->getName(), 'remember_2fa'));
    expect($queued)->not->toBeNull();

    $this->app['auth']->guard()->logout();
    session()->flush();

    expect(app(Login::class)(['identifier' => $user->email, 'password' => 'secret123']))->toEqual(PostAuthenticationFlowResult::pending('two-factor-challenge'));

    TwoFactorPlugin::get()->clearTwoFactorChallenge();
    $this->app['auth']->guard()->logout();
    session()->flush();

    // Simulating the browser sending the remember-device cookie back skips it.
    $this->app['request']->cookies->set($queued->getName(), $queued->getValue());

    expect(app(Login::class)(['identifier' => $user->email, 'password' => 'secret123']))->toEqual(PostAuthenticationFlowResult::authenticated());
});

test('replacing the secret revokes the trusted devices', function () {
    [$user, $secret] = enableTwoFactor();
    app(Login::class)(['identifier' => $user->email, 'password' => 'secret123']);
    app(ConfirmTwoFactorChallenge::class)(['code' => $this->nextOtp($secret), 'remember_device' => true]);
    Guardian::markPasswordConfirmed();

    $setup = app(PrepareTwoFactorSetup::class)($user);
    app(EnableTwoFactor::class)($user, ['code' => app(Google2FA::class)->getCurrentOtp($setup['secret'])]);

    $this->assertDatabaseMissing('guardian_two_factor_trusted_devices', ['revoked_at' => null]);
});

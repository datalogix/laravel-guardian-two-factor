<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\TwoFactor;

use Datalogix\Guardian\Actions\Login;
use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\Guardian\Support\AuthenticationFlowResult;
use Datalogix\GuardianTwoFactor\Actions\ConfirmTwoFactorChallenge;
use Datalogix\GuardianTwoFactor\Actions\EnableTwoFactor;
use Datalogix\GuardianTwoFactor\Actions\PrepareTwoFactorSetup;
use Datalogix\GuardianTwoFactor\Events\TwoFactorTrustedDeviceRemembered;
use Datalogix\GuardianTwoFactor\Tests\TestCase;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Hash;
use PragmaRX\Google2FA\Google2FA;

class TwoFactorTrustedDeviceChallengeTest extends TestCase
{
    protected function fortresses(): array
    {
        return [Fortress::make()->basic()->plugin(TwoFactorPlugin::make(rememberOnDevice: true, rememberForDays: 30))];
    }

    protected function enableTwoFactor(): array
    {
        $user = $this->createUser(['password' => Hash::make('secret123')]);

        $this->actingAs($user);
        Guardian::markPasswordConfirmed();

        $setup = app(PrepareTwoFactorSetup::class)($user);
        $code = app(Google2FA::class)->getCurrentOtp($setup['secret']);
        app(EnableTwoFactor::class)($user, ['code' => $code]);

        $this->app['auth']->guard()->logout();
        session()->flush();

        return [$user->fresh(), $setup['secret']];
    }

    public function test_confirming_with_remember_device_issues_a_trusted_device_cookie(): void
    {
        Event::fake([TwoFactorTrustedDeviceRemembered::class]);

        [$user, $secret] = $this->enableTwoFactor();
        app(Login::class)(['login' => $user->email, 'password' => 'secret123']);

        $code = $this->nextOtp($secret);
        app(ConfirmTwoFactorChallenge::class)(['code' => $code, 'remember_device' => true]);

        $cookieNames = collect(app('cookie')->getQueuedCookies())->map->getName();
        $this->assertTrue($cookieNames->contains(fn ($name) => str_contains($name, 'remember_2fa')));

        Event::assertDispatched(TwoFactorTrustedDeviceRemembered::class);
        $this->assertDatabaseCount('two_factor_trusted_devices', 1);
    }

    public function test_a_trusted_device_cookie_skips_the_challenge_on_the_next_login(): void
    {
        [$user, $secret] = $this->enableTwoFactor();
        app(Login::class)(['login' => $user->email, 'password' => 'secret123']);

        $code = $this->nextOtp($secret);
        app(ConfirmTwoFactorChallenge::class)(['code' => $code, 'remember_device' => true]);

        $queued = collect(app('cookie')->getQueuedCookies())->first(fn ($cookie) => str_contains($cookie->getName(), 'remember_2fa'));
        $this->assertNotNull($queued);

        $this->app['auth']->guard()->logout();
        session()->flush();

        $this->assertEquals(
            AuthenticationFlowResult::pending('two-factor-challenge'),
            app(Login::class)(['login' => $user->email, 'password' => 'secret123'])
        );

        TwoFactorPlugin::get()->clearTwoFactorChallenge();
        $this->app['auth']->guard()->logout();
        session()->flush();

        // Simulating the browser sending the remember-device cookie back skips it.
        $this->app['request']->cookies->set($queued->getName(), $queued->getValue());

        $this->assertEquals(
            AuthenticationFlowResult::authenticated(),
            app(Login::class)(['login' => $user->email, 'password' => 'secret123'])
        );
    }

    public function test_replacing_the_secret_revokes_the_trusted_devices(): void
    {
        [$user, $secret] = $this->enableTwoFactor();
        app(Login::class)(['login' => $user->email, 'password' => 'secret123']);
        app(ConfirmTwoFactorChallenge::class)(['code' => $this->nextOtp($secret), 'remember_device' => true]);
        Guardian::markPasswordConfirmed();

        $setup = app(PrepareTwoFactorSetup::class)($user);
        app(EnableTwoFactor::class)($user, ['code' => app(Google2FA::class)->getCurrentOtp($setup['secret'])]);

        $this->assertDatabaseMissing('two_factor_trusted_devices', ['revoked_at' => null]);
    }
}

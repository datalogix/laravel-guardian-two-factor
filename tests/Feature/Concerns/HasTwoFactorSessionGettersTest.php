<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\Concerns;

use Datalogix\Guardian\Actions\Login;
use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\GuardianTwoFactor\Actions\EnableTwoFactor;
use Datalogix\GuardianTwoFactor\Actions\PrepareTwoFactorSetup;
use Datalogix\GuardianTwoFactor\Enums\TwoFactorMethod;
use Datalogix\GuardianTwoFactor\Notifications\TwoFactorCodeNotification;
use Datalogix\GuardianTwoFactor\Tests\TestCase;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Notification;

class HasTwoFactorSessionGettersTest extends TestCase
{
    protected function fortresses(): array
    {
        return [Fortress::make()->basic()->plugin(TwoFactorPlugin::make(method: TwoFactorMethod::Email))];
    }

    protected function enableTwoFactorAndLogin(): array
    {
        $user = $this->createUser(['password' => Hash::make('secret123')]);
        $this->actingAs($user);
        Guardian::markPasswordConfirmed();
        $setup = app(PrepareTwoFactorSetup::class)($user, TwoFactorMethod::Email);
        $code = $this->lastDeliveredCode();
        app(EnableTwoFactor::class)($user, ['code' => $code]);
        $this->app['auth']->guard()->logout();
        session()->flush();

        Notification::fake();
        app(Login::class)(['login' => $user->email, 'password' => 'secret123'], remember: true);

        return [$user->fresh(), $setup['secret']];
    }

    public function test_challenge_session_getters_reflect_the_pending_challenge(): void
    {
        [$user] = $this->enableTwoFactorAndLogin();

        $this->assertIsArray(TwoFactorPlugin::get()->getTwoFactorChallengeSession());
        $this->assertTrue(TwoFactorPlugin::get()->getTwoFactorChallengeRemember());
        $this->assertSame(TwoFactorMethod::Email, TwoFactorPlugin::get()->getPendingTwoFactorChallengeMethod());
        $this->assertTrue(TwoFactorPlugin::get()->getPendingTwoFactorChallengeUser()->is($user));
    }

    public function test_resend_returns_false_without_a_pending_challenge(): void
    {
        $this->assertFalse(TwoFactorPlugin::get()->resendPendingTwoFactorChallengeCode());
    }

    public function test_resend_dispatches_a_new_code_for_a_pending_email_challenge(): void
    {
        Notification::fake();

        $this->enableTwoFactorAndLogin();

        $this->assertTrue(TwoFactorPlugin::get()->resendPendingTwoFactorChallengeCode());

        Notification::assertSentOnDemand(TwoFactorCodeNotification::class);
    }

    public function test_pending_setup_session_getters(): void
    {
        $user = $this->createUser();

        TwoFactorPlugin::get()->startPendingTwoFactorSetup($user, remember: true, method: TwoFactorMethod::Email);

        $this->assertIsArray(TwoFactorPlugin::get()->getPendingTwoFactorSetupSession());
        $this->assertTrue(TwoFactorPlugin::get()->hasPendingTwoFactorSetup());
        $this->assertTrue(TwoFactorPlugin::get()->getPendingTwoFactorSetupUser()->is($user));
        $this->assertTrue(TwoFactorPlugin::get()->getPendingTwoFactorSetupRemember());
        $this->assertSame(TwoFactorMethod::Email, TwoFactorPlugin::get()->getPendingTwoFactorSetupMethod());
    }

    public function test_complete_pending_two_factor_setup_login_returns_false_without_a_pending_user(): void
    {
        $this->assertFalse(TwoFactorPlugin::get()->completePendingTwoFactorSetupLogin());
    }

    public function test_complete_pending_two_factor_setup_login_finalizes_authentication(): void
    {
        $user = $this->createUser();
        TwoFactorPlugin::get()->startPendingTwoFactorSetup($user, remember: false);

        $this->assertTrue(TwoFactorPlugin::get()->completePendingTwoFactorSetupLogin());
        $this->assertTrue(Guardian::isAuthenticated());
        $this->assertTrue(Guardian::user()->is($user));
    }
}

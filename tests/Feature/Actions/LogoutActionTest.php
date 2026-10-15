<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\Actions;

use Datalogix\Guardian\Actions\Logout;
use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\GuardianPluginKit\Testing\Attributes\WithFortresses;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TwoFactorUser;
use Datalogix\GuardianTwoFactor\Tests\TestCase;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;

class LogoutActionTest extends TestCase
{
    public function test_it_ends_the_pending_two_factor_steps_of_every_fortress(): void
    {
        Guardian::getDefaultFortress()->plugin(TwoFactorPlugin::make());
        $user = $this->createUser();
        TwoFactorPlugin::get()->startTwoFactorSetup('JBSWY3DPEHPK3PXP', user: $user);
        TwoFactorPlugin::get()->startPendingTwoFactorSetup($user);
        $this->actingAs($user);

        app(Logout::class)();

        $this->assertNull(TwoFactorPlugin::get()->getTwoFactorSetupSession());
        $this->assertFalse(TwoFactorPlugin::get()->hasPendingTwoFactorSetup());
        $this->assertFalse(TwoFactorPlugin::get()->hasPendingTwoFactorChallenge());
    }

    protected function rememberingDevices(): array
    {
        return [Fortress::make()->basic()->plugin(TwoFactorPlugin::make(rememberOnDevice: true))];
    }

    #[WithFortresses('rememberingDevices')]
    public function test_it_keeps_the_trusted_device_for_the_next_login(): void
    {
        $user = $this->createUser();
        app(TwoFactorUser::class)->saveTwoFactorSecret($user, Guardian::getCurrentOrDefaultFortress(), 'JBSWY3DPEHPK3PXP');
        TwoFactorPlugin::get()->rememberTwoFactorOnCurrentDevice($user->fresh());
        $cookie = app('cookie')->queued('guardian_default_remember_2fa');
        app('cookie')->flushQueuedCookies();

        $this->actingAs($user);
        app(Logout::class)();

        // "Remember this device" is for the next logins, so signing out keeps it.
        $this->assertNull(app('cookie')->queued('guardian_default_remember_2fa'));

        $this->app['request']->cookies->set($cookie->getName(), $cookie->getValue());

        $this->assertFalse(TwoFactorPlugin::get()->requiresTwoFactorChallenge($user->fresh()));
    }
}

<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\Concerns;

use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\GuardianPluginKit\Testing\Fixtures\BareGuard;
use Datalogix\GuardianTwoFactor\Tests\TestCase;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Support\Facades\Auth;

class HasAuthUnsupportedGuardTest extends TestCase
{
    public function test_get_pending_two_factor_challenge_user_is_null_for_an_unsupported_guard(): void
    {
        Auth::extend('bare', fn () => new BareGuard);
        config(['auth.guards.bare' => ['driver' => 'bare']]);

        $fortress = Fortress::make()->basic()->plugin(TwoFactorPlugin::make())->guard('bare');
        Guardian::setCurrentFortress($fortress);

        // The pending user cannot be resolved without a provider.
        TwoFactorPlugin::get()->startTwoFactorChallenge($this->createUser());

        $this->assertNull(TwoFactorPlugin::get()->getPendingTwoFactorChallengeUser());
    }
}

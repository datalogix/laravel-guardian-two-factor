<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\TwoFactor;

use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\GuardianTwoFactor\Enums\TwoFactorMethod;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TwoFactorSessionManager;
use Datalogix\GuardianTwoFactor\Tests\TestCase;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Support\Facades\Hash;

class TwoFactorSessionManagerTest extends TestCase
{
    protected TwoFactorSessionManager $sessions;

    protected function setUp(): void
    {
        parent::setUp();

        $this->sessions = app(TwoFactorSessionManager::class);
    }

    protected function fortresses(): array
    {
        return [Fortress::make()->basic()->plugin(TwoFactorPlugin::make())];
    }

    protected function fortress()
    {
        return Guardian::getCurrentOrDefaultFortress();
    }

    public function test_challenge_lifecycle(): void
    {
        $user = $this->createUser();

        $this->sessions->startChallenge($this->fortress(), $user, true, TwoFactorMethod::Totp);

        $challenge = $this->sessions->getChallenge($this->fortress());
        $this->assertSame($user->id, $challenge['user_id']);
        $this->assertTrue($challenge['remember']);
        $this->assertSame('totp', $challenge['method']);

        $this->sessions->clearChallenge($this->fortress());
        $this->assertNull($this->sessions->getChallenge($this->fortress()));
    }

    public function test_setup_lifecycle(): void
    {
        $this->sessions->startSetup($this->fortress(), 'secret-value', TwoFactorMethod::Email);

        $setup = $this->sessions->getSetup($this->fortress());
        $this->assertSame('secret-value', $setup['secret']);
        $this->assertSame('email', $setup['method']);

        $this->sessions->clearSetup($this->fortress());
        $this->assertNull($this->sessions->getSetup($this->fortress()));
    }

    public function test_pending_setup_lifecycle(): void
    {
        $user = $this->createUser();

        $this->sessions->startPendingSetup($this->fortress(), $user, false, TwoFactorMethod::Totp);

        $pending = $this->sessions->getPendingSetup($this->fortress());
        $this->assertSame($user->id, $pending['user_id']);
        $this->assertFalse($pending['remember']);

        $this->sessions->clearPendingSetup($this->fortress());
        $this->assertNull($this->sessions->getPendingSetup($this->fortress()));
    }

    public function test_a_pending_challenge_ends_once_the_password_changes(): void
    {
        $user = $this->createUser();
        $this->sessions->startChallenge($this->fortress(), $user, false, TwoFactorMethod::Totp);

        $this->assertTrue($user->is(TwoFactorPlugin::get()->getPendingTwoFactorChallengeUser()));

        $user->forceFill(['password' => Hash::make('new-password')])->save();

        $this->assertNull(TwoFactorPlugin::get()->getPendingTwoFactorChallengeUser());
    }

    public function test_a_pending_setup_ends_once_the_password_changes(): void
    {
        $user = $this->createUser();
        $this->sessions->startPendingSetup($this->fortress(), $user, false, TwoFactorMethod::Totp);

        $this->assertTrue($user->is(TwoFactorPlugin::get()->getPendingTwoFactorSetupUser()));

        $user->forceFill(['password' => Hash::make('new-password')])->save();

        $this->assertNull(TwoFactorPlugin::get()->getPendingTwoFactorSetupUser());
    }
}

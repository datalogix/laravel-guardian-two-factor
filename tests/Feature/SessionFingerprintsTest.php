<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature;

use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\GuardianPluginKit\Testing\Attributes\WithFortresses;
use Datalogix\GuardianTwoFactor\Tests\TestCase;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;

class SessionFingerprintsTest extends TestCase
{
    protected function fortresses(): array
    {
        return [Fortress::make()->basic()->plugin(TwoFactorPlugin::make())];
    }

    protected function twoFactorWithoutItsFingerprint(): array
    {
        return [Fortress::make()->basic()->plugin(TwoFactorPlugin::make())->withoutSessionFingerprint('two-factor')];
    }

    public function test_the_plugin_adds_its_fingerprint(): void
    {
        $this->assertSame(['two-factor'], array_keys(Guardian::getSessionFingerprints()));
    }

    #[WithFortresses('twoFactorWithoutItsFingerprint')]
    public function test_its_fingerprint_can_be_removed(): void
    {
        $this->assertSame([], Guardian::getSessionFingerprints());
    }
}

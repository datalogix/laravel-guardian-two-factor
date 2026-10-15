<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\Auth;

use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\GuardianPluginKit\Events\CollectingUserData;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TrustedDevices;
use Datalogix\GuardianTwoFactor\Tests\TestCase;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;

class DataExportTest extends TestCase
{
    protected function fortresses(): array
    {
        return [Fortress::make()->basic()->plugin(TwoFactorPlugin::make(rememberOnDevice: true))];
    }

    public function test_trusted_devices_come_from_every_fortress(): void
    {
        $user = $this->createUser();
        $admin = Fortress::make()->admin();
        app(TrustedDevices::class)->issue($admin, $user);
        app(TrustedDevices::class)->issue(Guardian::getCurrentOrDefaultFortress(), $user);

        event($collecting = new CollectingUserData(Guardian::getCurrentOrDefaultFortress(), $user));
        $data = $collecting->sections;

        $this->assertEqualsCanonicalizing(['admin', 'default'], array_column($data['trusted_devices'], 'fortress_id'));
        $this->assertArrayNotHasKey('token_hash', $data['trusted_devices'][0]);
    }
}

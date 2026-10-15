<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\Support;

use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\GuardianPluginKit\Testing\Fixtures\User;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TrustedDevices;
use Datalogix\GuardianTwoFactor\Tests\TestCase;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Database\Eloquent\Relations\Relation;
use Illuminate\Support\Facades\DB;

/**
 * An application that adds a morph map after Guardian kept rows under the class name.
 */
class MorphTypesTest extends TestCase
{
    protected function fortresses(): array
    {
        return [Fortress::make()->basic()->plugin(TwoFactorPlugin::make(rememberOnDevice: true))];
    }

    protected function tearDown(): void
    {
        Relation::morphMap([], merge: false);

        parent::tearDown();
    }

    protected function aliasTheUser(): void
    {
        Relation::morphMap(['user' => User::class]);
    }

    public function test_new_rows_keep_the_morph_alias(): void
    {
        $this->aliasTheUser();
        $user = $this->createUser();

        app(TrustedDevices::class)->issue(Guardian::getCurrentOrDefaultFortress(), $user);

        $this->assertSame('user', DB::table('two_factor_trusted_devices')->value('authenticatable_type'));
    }

    public function test_rows_kept_under_the_class_name_still_count(): void
    {
        $user = $this->createUser();
        $fortress = Guardian::getCurrentOrDefaultFortress();
        $device = app(TrustedDevices::class)->issue($fortress, $user);

        $this->aliasTheUser();

        $this->assertTrue(app(TrustedDevices::class)->touchIfValid($fortress, $user, $device['id'], $device['token']));
    }
}

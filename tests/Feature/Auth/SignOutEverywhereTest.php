<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\Auth;

use Datalogix\Guardian\Events\SignedOutEverywhere;
use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\GuardianTwoFactor\Events\TwoFactorTrustedDevicesRevokedAll;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TrustedDevices;
use Datalogix\GuardianTwoFactor\Tests\TestCase;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;

class SignOutEverywhereTest extends TestCase
{
    protected function fortresses(): array
    {
        return [Fortress::make()->basic()->plugin(TwoFactorPlugin::make(rememberOnDevice: true))];
    }

    public function test_it_ends_every_remember_me_and_trusted_device(): void
    {
        Event::fake([SignedOutEverywhere::class, TwoFactorTrustedDevicesRevokedAll::class]);
        $user = $this->createUser(['remember_token' => 'old-token']);
        app(TrustedDevices::class)->issue(Fortress::make()->admin(), $user);

        Guardian::signOutEverywhere($user);

        $this->assertSame(0, DB::table('two_factor_trusted_devices')->whereNull('revoked_at')->count());
        $this->assertNotSame('old-token', $user->fresh()->remember_token);
        Event::assertDispatched(SignedOutEverywhere::class);
        Event::assertDispatched(TwoFactorTrustedDevicesRevokedAll::class, fn ($event) => $event->count === 1);
    }
}

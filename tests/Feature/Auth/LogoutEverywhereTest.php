<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\Auth;

use Datalogix\Guardian\Enums\AccountEvent;
use Datalogix\Guardian\Events\AccountEventRecorded;
use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\GuardianTwoFactor\Events\AllTwoFactorTrustedDevicesRevoked;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TrustedDevices;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;

use function Orchestra\Testbench\Pest\defineEnvironment;

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [Fortress::make()->basic()->plugin(TwoFactorPlugin::make(rememberOnDevice: true))]);
});

it('ends every remember me and trusted device', function () {
    Event::fake([AccountEventRecorded::class, AllTwoFactorTrustedDevicesRevoked::class]);
    $user = $this->createUser(['remember_token' => 'old-token']);
    app(TrustedDevices::class)->issue(Fortress::make()->admin(), $user);

    Guardian::logoutEverywhere($user);

    expect(DB::table('guardian_two_factor_trusted_devices')->whereNull('revoked_at')->count())->toBe(0);
    expect($user->fresh()->remember_token)->not->toBe('old-token');
    $this->assertAccountEventRecorded(AccountEvent::LoggedOutEverywhere, $user);
    Event::assertDispatched(AllTwoFactorTrustedDevicesRevoked::class, fn ($event) => $event->count === 1);
});

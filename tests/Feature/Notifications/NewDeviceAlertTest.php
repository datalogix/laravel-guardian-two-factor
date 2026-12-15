<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\Notifications;

use Datalogix\Guardian\Actions\Register;
use Datalogix\Guardian\Events\AccountEventRecorded;
use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\Guardian\Support\Flow\PostAuthenticationFlowResult;
use Datalogix\GuardianDevices\DevicesPlugin;
use Datalogix\GuardianDevices\Enums\DeviceAccountEvent;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Support\Facades\Event;

use function Orchestra\Testbench\Pest\defineEnvironment;

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [Fortress::make()->basic()->registration()->emailVerification()->plugin(DevicesPlugin::make())->plugin(TwoFactorPlugin::make(requireSetupOnLogin: true))]);
});

test('registration with required two-factor setup does not alert a new device', function () {
    Event::fake([AccountEventRecorded::class]);

    $result = app(Register::class)([
        'name' => 'Jane',
        'identifier' => 'jane@example.com',
        'password' => 'Secret-password-123',
        'password_confirmation' => 'Secret-password-123',
    ]);

    expect($result)->toEqual(PostAuthenticationFlowResult::pending('two-factor-setup'));

    TwoFactorPlugin::get()->finishPendingTwoFactorSetup();

    expect(TwoFactorPlugin::get()->completePendingTwoFactorSetupLogin()->isAuthenticated())->toBeTrue();
    expect(Guardian::user()->email)->toBe('jane@example.com');
    Event::assertNotDispatched(AccountEventRecorded::class, fn (AccountEventRecorded $event): bool => $event->type === DeviceAccountEvent::LoggedInFromNewDevice);
});

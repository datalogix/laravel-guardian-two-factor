<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature;

use Datalogix\Guardian\Enums\AccountEvent;
use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Support\EventTypes;
use Datalogix\GuardianTwoFactor\Enums\TwoFactorAccountEvent;
use Datalogix\GuardianTwoFactor\Tests\TestCase;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;

class EventTypesTest extends TestCase
{
    protected function fortresses(): array
    {
        return [Fortress::make()->basic()->plugin(TwoFactorPlugin::make())];
    }

    public function test_the_core_types_are_registered(): void
    {
        $types = app(EventTypes::class);

        $this->assertSame(AccountEvent::LoginSucceeded, $types->accountEvent('login_succeeded'));
        $this->assertSame(TwoFactorAccountEvent::RecoveryCodeUsed, $types->accountEvent('recovery_code_used'));
        $this->assertSame(TwoFactorAccountEvent::TwoFactorFailures, $types->accountEventFrom('two_factor_failures'));
        $this->assertNull($types->accountEvent('plan_changed'));
    }
}

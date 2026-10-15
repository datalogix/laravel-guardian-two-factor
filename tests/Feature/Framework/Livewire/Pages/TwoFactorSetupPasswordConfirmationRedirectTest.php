<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\Framework\Livewire\Pages;

use Datalogix\Guardian\Fortress;
use Datalogix\GuardianTwoFactor\Framework\Livewire\Pages\TwoFactorSetup;
use Datalogix\GuardianTwoFactor\Tests\TestCase;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Livewire\Livewire;
use PHPUnit\Framework\Attributes\Group;

#[Group('livewire')]
class TwoFactorSetupPasswordConfirmationRedirectTest extends TestCase
{
    protected function fortresses(): array
    {
        return [Fortress::make()->basic()->plugin(TwoFactorPlugin::make())];
    }

    public function test_prepare_redirects_to_password_confirmation_when_not_recently_confirmed(): void
    {
        $this->actingAs($this->createUser());

        Livewire::test(TwoFactorSetup::class)
            ->call('prepare')
            ->assertRedirect();
    }

    public function test_enable_redirects_to_password_confirmation_when_not_recently_confirmed(): void
    {
        $this->actingAs($this->createUser());

        Livewire::test(TwoFactorSetup::class)
            ->set('code', '123456')
            ->call('enable')
            ->assertRedirect();
    }

    public function test_disable_redirects_to_password_confirmation_when_not_recently_confirmed(): void
    {
        $this->actingAs($this->createUser());

        Livewire::test(TwoFactorSetup::class)
            ->call('disable')
            ->assertRedirect();
    }

    public function test_regenerate_recovery_codes_redirects_to_password_confirmation_when_not_recently_confirmed(): void
    {
        $this->actingAs($this->createUser());

        Livewire::test(TwoFactorSetup::class)
            ->call('regenerateRecoveryCodes')
            ->assertRedirect();
    }
}

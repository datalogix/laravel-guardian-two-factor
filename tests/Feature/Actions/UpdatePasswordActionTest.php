<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\Actions;

use Datalogix\Guardian\Actions\UpdatePassword;
use Datalogix\Guardian\Enums\AccountEvent;
use Datalogix\Guardian\Events\AccountEventRecorded;
use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TrustedDevices;
use Datalogix\GuardianTwoFactor\Tests\TestCase;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Hash;

class UpdatePasswordActionTest extends TestCase
{
    protected function fortresses(): array
    {
        return [Fortress::make()->basic()->passwordUpdate()->plugin(TwoFactorPlugin::make())];
    }

    protected function signIn(array $attributes = [])
    {
        $user = $this->createUser(['password' => Hash::make('current-password-123'), ...$attributes]);
        $this->actingAs($user);

        return $user;
    }

    protected function update(string $password = 'new-password-123', string $current = 'current-password-123'): void
    {
        app(UpdatePassword::class)([
            'current_password' => $current,
            'password' => $password,
            'password_confirmation' => $password,
        ]);
    }

    public function test_it_records_the_password_change_and_revokes_the_trusted_devices(): void
    {
        Event::fake([AccountEventRecorded::class]);
        $user = $this->signIn();
        app(TrustedDevices::class)->issue(Guardian::getCurrentOrDefaultFortress(), $user, 30);

        $this->update();

        Event::assertDispatched(AccountEventRecorded::class, fn (AccountEventRecorded $event) => $event->user->is($user) && $event->event === AccountEvent::PasswordChanged);
        $this->assertCount(0, app(TrustedDevices::class)->list(Guardian::getCurrentOrDefaultFortress(), $user));
    }
}

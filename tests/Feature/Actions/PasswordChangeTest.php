<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\Actions;

use Datalogix\Guardian\Enums\AccountEvent;
use Datalogix\Guardian\Events\AccountEventRecorded;
use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\Guardian\Testing\Fixtures\Actions\ChangePassword;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TrustedDevices;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Hash;

use function Orchestra\Testbench\Pest\defineEnvironment;

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [Fortress::make()->basic()->plugin(TwoFactorPlugin::make())]);
});

function loginUser(array $attributes = [])
{
    $user = test()->createUser(['password' => Hash::make('current-password-123'), ...$attributes]);
    test()->actingAs($user);

    return $user;
}

function update(string $password = 'new-password-123'): void
{
    app(ChangePassword::class)(Guardian::user(), $password);
}

it('records the password change and revokes the trusted devices', function () {
    Event::fake([AccountEventRecorded::class]);
    $user = loginUser();
    app(TrustedDevices::class)->issue(Guardian::getCurrentOrDefaultFortress(), $user, 30);

    update();

    Event::assertDispatched(AccountEventRecorded::class, fn (AccountEventRecorded $event) => $event->user->is($user) && $event->type === AccountEvent::PasswordChanged);
    expect(app(TrustedDevices::class)->list(Guardian::getCurrentOrDefaultFortress(), $user))->toHaveCount(0);
});

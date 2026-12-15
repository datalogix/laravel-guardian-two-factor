<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\Framework\Inertia;

use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Support\Facades\Hash;

use function Orchestra\Testbench\Pest\defineEnvironment;

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [Fortress::make()->inertia()->basic()->plugin(TwoFactorPlugin::make(
        method: 'sms',
        sendSmsCodeUsing: fn ($user, string $code, string $context, $fortress, string $recipient) => $this->sent[] = [$recipient, $code],
    ))]);
});

beforeEach(function () {
    // Each SMS sent: the number and the code.
    $this->sent = [];
    $this->actingAs($this->createUser(['password' => Hash::make('secret123')]));
    Guardian::markPasswordConfirmed();
});

test('the page asks for the number and shows it masked once on', function () {
    $this->assertInertiaPage($this->inertiaGet('/two-factor/setup'), 'Guardian/TwoFactorSetup', [
        'asksForPhone' => true,
        'phone' => '',
        'maskedPhone' => null,
        'endpoints.phone' => url('/two-factor/setup/phone'),
    ]);

    $this->inertiaPost('/two-factor/setup/prepare', ['phone' => '12'])->assertSessionHasErrors('phone');
    $this->inertiaPost('/two-factor/setup/prepare', ['phone' => '+1 555 123 4567']);
    $this->inertiaPost('/two-factor/setup/enable', ['code' => $this->sent[0][1]]);

    $this->assertInertiaPage($this->inertiaGet('/two-factor/setup'), 'Guardian/TwoFactorSetup', ['enabled' => true, 'maskedPhone' => '•••• 4567']);
});

test('the number is changed by a code sent to the new one', function () {
    $this->inertiaPost('/two-factor/setup/prepare', ['phone' => '+15551234567']);
    $this->inertiaPost('/two-factor/setup/enable', ['code' => $this->sent[0][1]]);

    $this->inertiaPost('/two-factor/setup/phone', ['phone' => '+15557654321']);
    $this->assertInertiaPage($this->inertiaGet('/two-factor/setup'), 'Guardian/TwoFactorSetup', ['enabled' => true, 'pending' => true]);
    $this->inertiaPost('/two-factor/setup/enable', ['code' => $this->sent[1][1]]);

    $this->assertInertiaPage($this->inertiaGet('/two-factor/setup'), 'Guardian/TwoFactorSetup', ['maskedPhone' => '•••• 4321', 'pending' => false]);
});

test('changing the number asks for the password again when the confirmation is stale', function () {
    $this->inertiaPost('/two-factor/setup/prepare', ['phone' => '+15551234567']);
    $this->inertiaPost('/two-factor/setup/enable', ['code' => $this->sent[0][1]]);
    Guardian::markPasswordConfirmed(time() - 86400);

    $this->inertiaPost('/two-factor/setup/phone', ['phone' => '+15557654321'])->assertRedirect(url('/confirm-password'));
    expect($this->sent)->toHaveCount(1);
});

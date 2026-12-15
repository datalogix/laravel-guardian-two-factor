<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\Framework\Livewire\Pages;

use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\GuardianTwoFactor\Enums\TwoFactorMethod;
use Datalogix\GuardianTwoFactor\Exceptions\TwoFactorDeliveryException;
use Datalogix\GuardianTwoFactor\Framework\Livewire\Pages\TwoFactorSetup;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Support\Facades\Hash;
use Livewire\Livewire;

use function Orchestra\Testbench\Pest\defineEnvironment;

pest()->group('livewire');

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [Fortress::make()->basic()->plugin(TwoFactorPlugin::make(
        method: 'sms',
        sendSmsCodeUsing: fn ($user, string $code, string $context, $fortress, string $recipient) => $this->sent[] = [$recipient, $code],
    ))]);
});

beforeEach(function () {
    // Each SMS sent: the number and the code.
    $this->sent = [];
    $user = $this->createUser(['password' => Hash::make('secret123')]);
    $this->actingAs($user);
    Guardian::markPasswordConfirmed();
});

test('the page asks for the number then sends the code to it', function () {
    Livewire::test(TwoFactorSetup::class)
        ->assertSet('asksForPhone', true)
        ->set('phone', '+1 555 123 4567')
        ->call('prepare')
        ->assertSet('pending', true)
        ->set('code', $this->sent[0][1] ?? '')
        ->call('enable')
        ->assertSet('enabled', true)
        ->assertSet('maskedPhone', '•••• 4567');

    expect($this->sent[0][0])->toBe('+15551234567');
});

test('a number that is not one is refused under its field', function () {
    Livewire::test(TwoFactorSetup::class)->set('phone', '12')->call('prepare')->assertHasErrors('phone')->assertSet('pending', false);
});

test('an emptied number is refused under its field', function () {
    $page = Livewire::test(TwoFactorSetup::class)->set('phone')->call('prepare')->assertHasErrors('phone')->assertSet('pending', false);
    $page->set('phone', '+15551234567')->call('prepare');
    $page->set('code', $this->sent[0][1])->call('enable');

    $page->set('phone', null)->call('changePhone')->assertHasErrors('phone')->assertSet('pending', false);
    expect($this->sent)->toHaveCount(1);
});

test('the number is changed by a code sent to the new one', function () {
    $page = Livewire::test(TwoFactorSetup::class)->set('phone', '+15551234567')->call('prepare');
    $page->set('code', $this->sent[0][1])->call('enable');

    $page->set('phone', '+15557654321')->call('changePhone')->assertSet('pending', true);
    $page->set('code', $this->sent[1][1])->call('enable')->assertSet('maskedPhone', '•••• 4321');

    expect($this->sent[1][0])->toBe('+15557654321');
});

test('the number is changed only while SMS is on', function () {
    Livewire::test(TwoFactorSetup::class)->set('phone', '+15557654321')->call('changePhone')->assertSet('pending', false);

    expect($this->sent)->toBe([]);
});

test('changing the number asks for the password again', function () {
    $page = Livewire::test(TwoFactorSetup::class)->set('phone', '+15551234567')->call('prepare');
    $page->set('code', $this->sent[0][1])->call('enable');
    Guardian::markPasswordConfirmed(time() - 86400);

    $page->set('phone', '+15557654321')->call('changePhone')->assertRedirect();
    expect($this->sent)->toHaveCount(1);
});

test('a new number is refused under its field and too many codes are told', function () {
    $page = Livewire::test(TwoFactorSetup::class)->set('phone', '+15551234567')->call('prepare');
    $page->set('code', $this->sent[0][1])->call('enable');
    TwoFactorPlugin::get()->configure(twoFactorSetupResendMaxAttempts: 1);

    $page->set('phone', '+15557654321')->call('changePhone')->assertHasNoErrors('phone')->assertSet('pending', false);
    $page->set('phone', '12')->call('changePhone')->assertHasErrors('phone');
    expect($this->sent)->toHaveCount(1);
});

test('too many codes on setting it up are told', function () {
    TwoFactorPlugin::get()->configure(twoFactorSetupResendMaxAttempts: 1);
    $page = Livewire::test(TwoFactorSetup::class)->set('phone', '+15551234567')->call('prepare');

    $page->call('prepare')->assertHasNoErrors('phone');
    expect($this->sent)->toHaveCount(1);
});

test('a code that cannot be sent is told and leaves no setup', function () {
    $page = Livewire::test(TwoFactorSetup::class)->set('phone', '+15551234567')->call('prepare')->assertSet('pending', true);
    TwoFactorPlugin::get()->configure(sendSmsCodeUsing: fn () => throw TwoFactorDeliveryException::unavailableMethod(TwoFactorMethod::Sms));

    $page->call('prepare')->assertHasNoErrors()->assertSet('pending', false);

    expect(session('status'))->toContain("We can't send codes by SMS right now.");
    Livewire::test(TwoFactorSetup::class)->assertSet('pending', false);
});

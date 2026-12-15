<?php

namespace Datalogix\GuardianTwoFactor\Tests\Blade;

use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\GuardianTwoFactor\Framework\Livewire\Pages\TwoFactorChallenge;
use Datalogix\GuardianTwoFactor\Framework\Livewire\Pages\TwoFactorSetup;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Livewire\Livewire;

use function Orchestra\Testbench\Pest\defineEnvironment;

pest()->group('livewire');

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [Fortress::make()->basic()->plugin(TwoFactorPlugin::make(
        method: 'sms',
        sendSmsCodeUsing: fn ($user, string $code) => $this->codes[] = $code,
    ))]);
});

beforeEach(function () {
    $this->codes = [];
    $this->actingAs($this->createUser());
    Guardian::markPasswordConfirmed();
});

it('asks for the number first', function () {
    $this->assertRendersInBothLanguages(fn () => $this->get('/two-factor/setup'), ['Mobile number', 'Send code']);

    $this->get('/two-factor/setup')->assertSee('name="phone"', false)->assertDontSee(__('Generate setup secret'));
});

test('then it asks for the code sent', function () {
    Livewire::test(TwoFactorSetup::class)->set('phone', '+15551234567')->call('prepare')
        ->assertSee(__('We sent a 6-digit verification code by SMS. Enter it below to enable two-factor authentication.'))
        ->assertSee(__('Send the code again'))
        ->assertDontSeeHtml('role="img"');
});

test('once on it shows the number masked and lets it change', function () {
    $page = Livewire::test(TwoFactorSetup::class)->set('phone', '+15551234567')->call('prepare');
    $page->set('code', $this->codes[0])->call('enable')
        ->assertSee('•••• 4567')
        ->assertSee(__('Change number'))
        ->assertSee(__('New mobile number'));

    $page->set('phone', '+15557654321')->call('changePhone')
        ->assertSee(__('Use this number'))
        ->assertDontSee(__('Change number'));
});

test('the challenge sends the code again', function () {
    $page = Livewire::test(TwoFactorSetup::class)->set('phone', '+15551234567')->call('prepare');
    $page->set('code', $this->codes[0])->call('enable');
    $user = Guardian::user();
    $this->app['auth']->guard()->logout();
    TwoFactorPlugin::get()->startTwoFactorChallenge($user->fresh());

    Livewire::test(TwoFactorChallenge::class)
        ->assertSee(__('Enter the code we sent by SMS.'))
        ->assertSee(__('Send the code again'))
        ->assertSeeHtml('wire:click="resend"');
});

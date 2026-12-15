<?php

namespace Datalogix\GuardianTwoFactor\Tests\Blade;

use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\Guardian\Testing\Fixtures\User;
use Datalogix\GuardianTwoFactor\Actions\EnableTwoFactor;
use Datalogix\GuardianTwoFactor\Actions\PrepareTwoFactorSetup;
use Datalogix\GuardianTwoFactor\Framework\Livewire\Pages\TwoFactorSetup;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TrustedDevices;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Support\Facades\Notification;
use Livewire\Livewire;
use PragmaRX\Google2FA\Google2FA;

use function Orchestra\Testbench\Pest\defineEnvironment;

pest()->group('livewire');

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [
        Fortress::make()->product()->default()
            ->emailVerification(isRequired: false)
            ->plugin(TwoFactorPlugin::make(rememberOnDevice: true)),
    ]);
});

beforeEach(function () {
    Notification::fake();
});

function loginUser(array $attributes = []): User
{
    $user = test()->createUser(['email' => 'me@example.com', 'email_verified_at' => now(), ...$attributes]);
    test()->actingAs($user);

    return $user;
}

function enableTwoFactor(User $user): void
{
    Guardian::markPasswordConfirmed();
    $setup = app(PrepareTwoFactorSetup::class)($user);
    app(EnableTwoFactor::class)($user, ['code' => app(Google2FA::class)->getCurrentOtp($setup['secret'])]);
}

function startChallenge(): void
{
    $user = loginUser();
    enableTwoFactor($user);
    app('auth')->guard()->logout();
    TwoFactorPlugin::get()->startTwoFactorChallenge($user->fresh());
}

test('two-factor setup from disabled to enabled', function () {
    loginUser();
    Guardian::markPasswordConfirmed();

    $this->assertRendersInBothLanguages(fn () => $this->get('/two-factor/setup'), [
        'Two-factor authentication',
        'Two-factor authentication is disabled.',
        'Generate setup secret',
    ]);

    $page = Livewire::test(TwoFactorSetup::class)->call('prepare')
        ->assertSee(__('Scan the QR code with your authenticator app, or enter the secret by hand, then type the code it shows.'))
        ->assertSee(__('Secret'))
        ->assertSee(__('OTPAuth URI'))
        ->assertSeeHtml('role="img"')
        ->assertSeeHtml('<svg');

    $page->set('code', app(Google2FA::class)->getCurrentOtp($page->get('secret')))
        ->call('enable')
        ->assertSee(__('Two-factor authentication is enabled for your account.'))
        ->assertSee(__('Recovery codes'))
        ->assertSee(__('Copy codes'))
        ->assertSee(__('Regenerate recovery codes'))
        ->assertSeeHtml('wire:confirm="'.e(__('Disable two-factor authentication?')).'"');
});

test('the trusted devices can be revoked', function () {
    $user = loginUser();
    enableTwoFactor($user);
    app(TrustedDevices::class)->issue(Guardian::getCurrentOrDefaultFortress(), $user, name: 'Work laptop');
    app(TrustedDevices::class)->issue(Guardian::getCurrentOrDefaultFortress(), $user, name: 'Phone');

    $this->assertRendersInBothLanguages(fn () => $this->get('/two-factor/setup'), [
        'Trusted devices',
        'Revoke',
        'Revoke all trusted devices',
    ], ['Work laptop', 'Phone']);

    $this->get('/two-factor/setup')
        ->assertSee('wire:click="revokeTrustedDevice(', false)
        ->assertSee('wire:click="revokeAllTrustedDevices"', false)
        ->assertSee('wire:confirm="'.e(__('Revoke this device?')).'"', false)
        ->assertSee('wire:confirm="'.e(__('Revoke all trusted devices?')).'"', false);
});

test('two-factor challenge', function () {
    startChallenge();

    $this->assertRendersInBothLanguages(fn () => $this->get('/two-factor/challenge'), [
        'Two-factor authentication',
        'Enter the code from your authenticator app.',
        'Verification code',
        'Recovery code',
        'Use a recovery code instead',
        'Continue',
        ['Remember this device for :days days', ['days' => 30]],
    ]);

    $this->get('/two-factor/challenge')
        ->assertSee('wire:model="recovery_code"', false)
        ->assertSee('wire:model="remember_device"', false)
        ->assertDontSee(__('Send the code again'));
});

test('the slots of the setup are placed like those of the Inertia pages', function () {
    loginUser();
    Guardian::markPasswordConfirmed();
    Guardian::getCurrentOrDefaultFortress()
        ->slot('two-factor-setup.before', 'before', livewire: fn () => '<p>slot: before</p>')
        ->slot('two-factor-setup.after', 'after', livewire: fn () => '<p>slot: after</p>');

    $this->get('/two-factor/setup')->assertOk()->assertSeeInOrder([
        'Two-factor authentication',
        'slot: before',
        'Generate setup secret',
        'slot: after',
    ], false);
});

test('the before slot of the challenge comes under the title', function () {
    startChallenge();
    Guardian::getCurrentOrDefaultFortress()
        ->slot('two-factor-challenge.before', 'before', livewire: fn () => '<p>slot: before</p>')
        ->slot('two-factor-challenge.after', 'after', livewire: fn () => '<p>slot: after</p>');

    $this->get('/two-factor/challenge')->assertOk()->assertSeeInOrder([
        'Two-factor authentication',
        'slot: before',
        'name="code"',
        'Continue',
        'slot: after',
    ], false);
});

<?php

namespace Datalogix\GuardianTwoFactor\Tests\Tallkit;

use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\Guardian\Testing\Fixtures\User;
use Datalogix\GuardianTwoFactor\Actions\EnableTwoFactor;
use Datalogix\GuardianTwoFactor\Actions\PrepareTwoFactorSetup;
use Datalogix\GuardianTwoFactor\Framework\Livewire\Pages\TwoFactorSetup;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TrustedDevices;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TwoFactorUser;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Support\Facades\DB;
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

test('two-factor setup from disabled to enabled', function () {
    $user = loginUser();
    Guardian::markPasswordConfirmed();

    $this->assertRendersInBothLanguages(fn () => $this->get('/two-factor/setup'), [
        'Two-factor authentication is disabled.',
        'Generate setup secret',
    ]);

    $page = Livewire::test(TwoFactorSetup::class)->call('prepare')
        ->assertSee(__('Scan the QR code with your authenticator app, or enter the secret by hand, then type the code it shows.'))
        ->assertSee(__('Secret'))
        ->assertSee(__('Copy secret'))
        ->assertSee(__('OTPAuth URI'))
        ->assertSee(__('Copy URI'))
        ->assertSeeHtml('autofocus');

    $page->set('code', app(Google2FA::class)->getCurrentOtp($page->get('secret')))
        ->call('enable')
        ->assertSee(__('Two-factor authentication is enabled for your account.'))
        ->assertSeeHtml('<h2')
        ->assertSee(__('Recovery codes'))
        ->assertSee(__('Store them safely: each one can be used once if you lose access to your authenticator.'))
        ->assertSee(__('Regenerate recovery codes'));
});

test('the setup title is the heading of the page', function () {
    loginUser();
    Guardian::markPasswordConfirmed();

    $this->get('/two-factor/setup')->assertSee('<h1', false);
});

test('the setup shows the status once, also above a form', function () {
    $user = loginUser();
    Guardian::markPasswordConfirmed();
    app(PrepareTwoFactorSetup::class)($user);

    $response = $this->withSession(['status' => 'Something happened.'])->get('/two-factor/setup')
        ->assertSee(__('Enable two-factor'));

    expect(substr_count($response->getContent(), 'Something happened.'))->toBe(1);
});

test('the setup tells when the secret cannot be read', function () {
    $user = loginUser();
    Guardian::markPasswordConfirmed();
    $setup = app(PrepareTwoFactorSetup::class)($user);
    app(EnableTwoFactor::class)($user, ['code' => app(Google2FA::class)->getCurrentOtp($setup['secret'])]);
    DB::table('users')->where('id', $user->id)->update(['two_factor_secret' => 'not-encrypted-data']);
    $this->app->forgetInstance(TwoFactorUser::class);
    $this->actingAs($user->fresh());

    Livewire::test(TwoFactorSetup::class)
        ->assertSee(__('We could not verify your two-factor secret. Please disable and set up two-factor authentication again.'))
        ->assertSeeHtml('data-tallkit-alert');
});

test('the trusted devices can be revoked', function () {
    $user = loginUser();
    Guardian::markPasswordConfirmed();
    $setup = app(PrepareTwoFactorSetup::class)($user);
    app(EnableTwoFactor::class)($user, ['code' => app(Google2FA::class)->getCurrentOtp($setup['secret'])]);
    app(TrustedDevices::class)->issue(Guardian::getCurrentOrDefaultFortress(), $user, name: 'Work laptop');
    app(TrustedDevices::class)->issue(Guardian::getCurrentOrDefaultFortress(), $user, name: 'Phone');

    $this->assertRendersInBothLanguages(fn () => $this->get('/two-factor/setup'), [
        'Trusted devices',
        'Revoke',
        'Revoke all trusted devices',
    ], ['Work laptop', 'Phone']);

    $this->get('/two-factor/setup')
        ->assertSee('revokeTrustedDevice(', false)
        ->assertSee('$tallkit.confirm(', false)
        ->assertSee(__('Revoke this device?'), false)
        ->assertSee(__('Revoke all trusted devices?'), false)
        ->assertSee(__('Disable two-factor authentication?'), false)
        ->assertDontSee('wire:confirm', false);
});

test('two-factor challenge', function () {
    $user = loginUser();
    Guardian::markPasswordConfirmed();
    $setup = app(PrepareTwoFactorSetup::class)($user);
    app(EnableTwoFactor::class)($user, ['code' => app(Google2FA::class)->getCurrentOtp($setup['secret'])]);
    $this->app['auth']->guard()->logout();
    TwoFactorPlugin::get()->startTwoFactorChallenge($user->fresh());

    $this->assertRendersInBothLanguages(fn () => $this->get('/two-factor/challenge'), [
        'Two-factor authentication',
        'Enter the code from your authenticator app.',
        'Verification code',
        'Use a recovery code instead',
        'Continue',
        ['Remember this device for :days days', ['days' => 30]],
    ]);

    $this->get('/two-factor/challenge')->assertSee('<h1', false)->assertSee('autofocus', false);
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
    $user = loginUser();
    Guardian::markPasswordConfirmed();
    $setup = app(PrepareTwoFactorSetup::class)($user);
    app(EnableTwoFactor::class)($user, ['code' => app(Google2FA::class)->getCurrentOtp($setup['secret'])]);
    $this->app['auth']->guard()->logout();
    TwoFactorPlugin::get()->startTwoFactorChallenge($user->fresh());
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

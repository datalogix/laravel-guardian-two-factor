<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\Framework\Livewire\Pages;

use Datalogix\Guardian\Fortress;
use Datalogix\GuardianTwoFactor\Actions\EnableTwoFactor;
use Datalogix\GuardianTwoFactor\Actions\PrepareTwoFactorSetup;
use Datalogix\GuardianTwoFactor\Framework\Livewire\Pages\TwoFactorSetup;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TwoFactorUser;
use Datalogix\GuardianTwoFactor\Tests\Concerns\LogsInToMountTheSetup;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\RateLimiter;
use Livewire\Livewire;
use PragmaRX\Google2FA\Google2FA;

use function Orchestra\Testbench\Pest\defineEnvironment;

uses(LogsInToMountTheSetup::class);

pest()->group('livewire');

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [Fortress::make()->basic()->plugin(TwoFactorPlugin::make())]);
});

function enableTwoFactorFor($user): void
{
    $setup = app(PrepareTwoFactorSetup::class)($user);
    $code = app(Google2FA::class)->getCurrentOtp($setup['secret']);
    app(EnableTwoFactor::class)($user, ['code' => $code]);
}

test('guests without a pending setup are redirected to login', function () {
    Livewire::test(TwoFactorSetup::class)->assertRedirect();
});

test('mounting for an already enabled user reads back its recovery code count', function () {
    enableTwoFactorFor($this->loginUser());

    // A fresh mount reads the codes back from storage.
    $component = Livewire::test(TwoFactorSetup::class)->assertOk();

    expect($component->get('enabled'))->toBeTrue();
    expect($component->get('canManageRecoveryCodes'))->toBeTrue();
    expect($component->get('recoveryCodesCount'))->toBe(8);
    expect($component->get('recoveryCodes'))->toBe([]);
});

test('remounting with a pending TOTP setup rebuilds its QR code', function () {
    app(PrepareTwoFactorSetup::class)($this->loginUser());

    $component = Livewire::test(TwoFactorSetup::class)->assertOk();

    expect($component->get('enabled'))->toBeFalse();
    expect($component->get('pending'))->toBeTrue();
    expect($component->get('secret'))->not->toBeNull();
    expect($component->get('uri'))->not->toBeNull();
    expect($component->get('qrSvg'))->toContain('<svg');
});

it('reports the secret as unreadable instead of crashing', function () {
    $user = $this->loginUser();
    enableTwoFactorFor($user);

    DB::table('users')->where('id', $user->id)->update(['two_factor_secret' => 'not-encrypted-data']);

    // TwoFactorUser is scoped: a fresh one, like a new request, does not hold the old secret.
    $this->app->forgetInstance(TwoFactorUser::class);

    // actingAs() pinned the user from before the corruption.
    $this->actingAs($user->fresh());

    // mount() directly: rendering the view needs the optional tallkit package.
    $component = new TwoFactorSetup;
    $component->mount();

    expect($component->enabled)->toBeTrue();
    expect($component->secretUnreadable)->toBeTrue();
    expect($component->recoveryCodes)->toBe([]);
});

test('trusted devices stay empty when the setup user is resolved but not authenticated', function () {
    $user = $this->loginUser();
    enableTwoFactorFor($user);
    $this->app['auth']->guard()->logout();
    session()->flush();

    // A pending setup of a user who has two-factor: Guardian::user() is still null.
    TwoFactorPlugin::get()->startPendingTwoFactorSetup($user->fresh(), remember: false);

    // mount() is exercised directly, for the same reason as above.
    $component = new TwoFactorSetup;
    $component->mount();

    expect($component->enabled)->toBeTrue();
    expect($component->trustedDevices)->toBe([]);
});

test('continuing a log in no longer waiting sends the user to the login', function () {
    TwoFactorPlugin::get()->startPendingTwoFactorSetup($this->createUser());
    TwoFactorPlugin::get()->finishPendingTwoFactorSetup();

    Livewire::test(TwoFactorSetup::class)
        ->assertSet('awaitingContinueAfterSetup', true)
        ->call('continueAfterSetup')
        ->assertRedirect(url('/login'));

    expect(TwoFactorPlugin::get()->hasPendingTwoFactorSetup())->toBeFalse();
});

test('continuing is a no op while the setup is not finished', function () {
    TwoFactorPlugin::get()->startPendingTwoFactorSetup($this->createUser());

    Livewire::test(TwoFactorSetup::class)
        ->assertSet('awaitingContinueAfterSetup', false)
        ->call('continueAfterSetup')
        ->assertNoRedirect();
});

test('regenerating the recovery codes too often is told', function () {
    enableTwoFactorFor($this->loginUser());
    $page = Livewire::test(TwoFactorSetup::class);
    RateLimiter::shouldReceive('hit')->andReturn(PHP_INT_MAX);
    RateLimiter::shouldReceive('availableIn')->andReturn(42);

    $page->call('regenerateRecoveryCodes')->assertSet('recoveryCodes', [])->assertHasNoErrors();
});

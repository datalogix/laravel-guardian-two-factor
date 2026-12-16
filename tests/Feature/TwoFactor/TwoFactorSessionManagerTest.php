<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\TwoFactor;

use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\Guardian\Testing\Fixtures\BareGuard;
use Datalogix\GuardianTwoFactor\Enums\TwoFactorMethod;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TwoFactorSessionManager;
use Datalogix\GuardianTwoFactor\Tests\Concerns\ReadsTheCurrentFortress;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Crypt;
use Illuminate\Support\Facades\Hash;

use function Orchestra\Testbench\Pest\defineEnvironment;

uses(ReadsTheCurrentFortress::class);

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [Fortress::make()->basic()->plugin(TwoFactorPlugin::make())]);
});

beforeEach(function () {
    $this->sessions = app(TwoFactorSessionManager::class);
});

test('challenge lifecycle', function () {
    $user = $this->createUser();

    $this->sessions->startChallenge($this->fortress(), $user, true, TwoFactorMethod::Totp);

    $challenge = $this->sessions->getChallenge($this->fortress());
    expect($challenge['user_id'])->toBe($user->id);
    expect($challenge['remember'])->toBeTrue();
    expect($challenge['method'])->toBe('totp');

    $this->sessions->clearChallenge($this->fortress());
    expect($this->sessions->getChallenge($this->fortress()))->toBeNull();
});

test('setup lifecycle', function () {
    $this->sessions->startSetup($this->fortress(), 'secret-value', TwoFactorMethod::Email);

    $setup = $this->sessions->getSetup($this->fortress());
    expect($setup['secret'])->toBe('secret-value');
    expect($setup['method'])->toBe('email');

    $this->sessions->clearSetup($this->fortress());
    expect($this->sessions->getSetup($this->fortress()))->toBeNull();
});

test('the secret of a setup is kept encrypted in the session', function () {
    $this->sessions->startSetup($this->fortress(), 'secret-value', TwoFactorMethod::Totp);

    $stored = session(TwoFactorPlugin::get()->getTwoFactorSetupSessionKey())['secret'];

    expect($stored)->not->toContain('secret-value');
    expect(Crypt::decryptString($stored))->toBe('secret-value');
});

test('a setup whose secret cannot be decrypted ends', function (mixed $secret) {
    $key = TwoFactorPlugin::get()->getTwoFactorSetupSessionKey();
    $this->sessions->startSetup($this->fortress(), 'secret-value', TwoFactorMethod::Totp);
    session()->put($key, [...session($key), 'secret' => $secret]);

    expect($this->sessions->getSetup($this->fortress()))->toBeNull();
    expect(session()->has($key))->toBeFalse();
})->with([
    'in the clear' => ['secret-value'],
    'missing' => [null],
]);

test('pending setup lifecycle', function () {
    $user = $this->createUser();

    $this->sessions->startPendingSetup($this->fortress(), $user, false, TwoFactorMethod::Totp);

    $pending = $this->sessions->getPendingSetup($this->fortress());
    expect($pending['user_id'])->toBe($user->id);
    expect($pending['remember'])->toBeFalse();

    $this->sessions->clearPendingSetup($this->fortress());
    expect($this->sessions->getPendingSetup($this->fortress()))->toBeNull();
});

test('finishing a pending setup that expired starts none', function () {
    $this->sessions->startPendingSetup($this->fortress(), $this->createUser(), false, TwoFactorMethod::Totp);
    $this->travel(TwoFactorPlugin::get()->getTwoFactorSetupExpireSeconds() + 1)->seconds();

    $this->sessions->finishPendingSetup($this->fortress());

    expect(session()->has(TwoFactorPlugin::get()->getPendingTwoFactorSetupSessionKey()))->toBeFalse();
});

test('a pending challenge ends once the password changes', function () {
    $user = $this->createUser();
    $this->sessions->startChallenge($this->fortress(), $user, false, TwoFactorMethod::Totp);

    expect($user->is(TwoFactorPlugin::get()->getPendingTwoFactorChallengeUser()))->toBeTrue();

    $user->forceFill(['password' => Hash::make('new-password')])->save();

    expect(TwoFactorPlugin::get()->getPendingTwoFactorChallengeUser())->toBeNull();
});

test('a pending setup ends once the password changes', function () {
    $user = $this->createUser();
    $this->sessions->startPendingSetup($this->fortress(), $user, false, TwoFactorMethod::Totp);

    expect($user->is(TwoFactorPlugin::get()->getPendingTwoFactorSetupUser()))->toBeTrue();

    $user->forceFill(['password' => Hash::make('new-password')])->save();

    expect(TwoFactorPlugin::get()->getPendingTwoFactorSetupUser())->toBeNull();
});

test('get pending two-factor challenge user is null for an unsupported guard', function () {
    Auth::extend('bare', fn () => new BareGuard);
    config(['auth.guards.bare' => ['driver' => 'bare']]);

    $fortress = Fortress::make()->basic()->plugin(TwoFactorPlugin::make())->guard('bare');
    Guardian::setCurrentFortress($fortress);

    // The pending user cannot be resolved without a provider.
    TwoFactorPlugin::get()->startTwoFactorChallenge($this->createUser());

    expect(TwoFactorPlugin::get()->getPendingTwoFactorChallengeUser())->toBeNull();
});

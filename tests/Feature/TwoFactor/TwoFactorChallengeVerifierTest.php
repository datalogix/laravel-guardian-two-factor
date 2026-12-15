<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\TwoFactor;

use Datalogix\Guardian\Fortress;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\Totp;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TwoFactorChallengeVerifier;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TwoFactorUser;
use Datalogix\GuardianTwoFactor\Tests\Concerns\ReadsTheCurrentFortress;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Support\Facades\Cache;
use PragmaRX\Google2FA\Google2FA;

uses(ReadsTheCurrentFortress::class);

function saveTheSecretOf($user, string $secret): void
{
    app(TwoFactorUser::class)->saveTwoFactorSecret($user, test()->fortress(), $secret);
}

test('a valid TOTP code is accepted', function () {
    $secret = app(Totp::class)->generateSecret();
    $user = $this->createUser();
    saveTheSecretOf($user, $secret);

    $code = app(Google2FA::class)->getCurrentOtp($secret);
    $result = app(TwoFactorChallengeVerifier::class)->verify($user->fresh(), $this->fortress(), $code);

    expect($result->isValid())->toBeTrue();
    expect($result->usedRecoveryCode())->toBeFalse();
});

test('a TOTP code used in one fortress cannot be replayed in another', function () {
    $secret = app(Totp::class)->generateSecret();
    $user = $this->createUser();
    saveTheSecretOf($user, $secret);

    $code = app(Google2FA::class)->getCurrentOtp($secret);
    $verifier = app(TwoFactorChallengeVerifier::class);

    expect($verifier->verify($user->fresh(), $this->fortress(), $code)->isValid())->toBeTrue();
    expect($verifier->verify($user->fresh(), Fortress::make()->id('admin')->basic()->plugin(TwoFactorPlugin::make()), $code)->isValid())->toBeFalse();
});

test('the same TOTP code cannot be replayed', function () {
    $secret = app(Totp::class)->generateSecret();
    $user = $this->createUser();
    saveTheSecretOf($user, $secret);

    $code = app(Google2FA::class)->getCurrentOtp($secret);
    $verifier = app(TwoFactorChallengeVerifier::class);

    $first = $verifier->verify($user->fresh(), $this->fortress(), $code);
    $second = $verifier->verify($user->fresh(), $this->fortress(), $code);

    expect($first->isValid())->toBeTrue();
    expect($second->isValid())->toBeFalse();
});

test('a recovery code is accepted when TOTP fails', function () {
    $secret = app(Totp::class)->generateSecret();
    $user = $this->createUser();
    saveTheSecretOf($user, $secret);
    app(TwoFactorUser::class)->saveTwoFactorRecoveryCodes($user, $this->fortress(), ['recovery-code-1']);

    $result = app(TwoFactorChallengeVerifier::class)->verify($user->fresh(), $this->fortress(), 'recovery-code-1');

    expect($result->isValid())->toBeTrue();
    expect($result->usedRecoveryCode())->toBeTrue();
});

test('invalid code is rejected', function () {
    $secret = app(Totp::class)->generateSecret();
    $user = $this->createUser();
    saveTheSecretOf($user, $secret);

    $result = app(TwoFactorChallengeVerifier::class)->verify($user->fresh(), $this->fortress(), '000000');

    expect($result->isValid())->toBeFalse();
    expect($result->usedRecoveryCode())->toBeFalse();
});

test('the same TOTP code sent twice at the same time logs in once', function () {
    $secret = app(Totp::class)->generateSecret();
    $user = $this->createUser();
    saveTheSecretOf($user, $secret);

    $code = app(Google2FA::class)->getCurrentOtp($secret);
    $verifier = app(TwoFactorChallengeVerifier::class);
    $lastUsed = app(TwoFactorChallengeVerifier::class)->replayCacheKey($user, $secret);

    expect($verifier->verify($user->fresh(), $this->fortress(), $code)->isValid())->toBeTrue();

    // The second request read the last used step before the first one stored it.
    Cache::forget($lastUsed);

    expect($verifier->verify($user->fresh(), $this->fortress(), $code)->isValid())->toBeFalse();
});

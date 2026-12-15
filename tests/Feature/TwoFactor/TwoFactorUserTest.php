<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\TwoFactor;

use Datalogix\GuardianTwoFactor\Enums\TwoFactorMethod;
use Datalogix\GuardianTwoFactor\Exceptions\TwoFactorSecretDecryptionException;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TwoFactorUser;
use Datalogix\GuardianTwoFactor\Tests\Concerns\ReadsTheCurrentFortress;
use Datalogix\GuardianTwoFactor\Tests\Fixtures\ContractTwoFactorUser;
use Illuminate\Support\Facades\DB;

uses(ReadsTheCurrentFortress::class);

beforeEach(function () {
    $this->manager = app(TwoFactorUser::class);
});

test('column based secret round trips through encryption', function () {
    $user = $this->createUser();

    $this->manager->saveTwoFactorSecret($user, $this->fortress(), 'topsecret');

    expect($user->fresh()->two_factor_secret)->not->toBe('topsecret');
    expect($this->manager->getTwoFactorSecret($user->fresh(), $this->fortress()))->toBe('topsecret');
});

test('secret is prefixed with the method when not TOTP', function () {
    $user = $this->createUser();

    $this->manager->saveTwoFactorSecret($user, $this->fortress(), TwoFactorMethod::Email->value.':abc123');

    expect($this->manager->getTwoFactorMethod($user->fresh(), $this->fortress()))->toBe(TwoFactorMethod::Email);
    expect($this->manager->getTwoFactorSecret($user->fresh(), $this->fortress()))->toBe('abc123');
});

test('has two-factor enabled requires a confirmed at timestamp', function () {
    $user = $this->createUser();

    expect($this->manager->hasTwoFactorEnabled($user, $this->fortress()))->toBeFalse();

    $this->manager->saveTwoFactorSecret($user, $this->fortress(), 'secret');
    $user = $user->fresh();

    expect($this->manager->hasTwoFactorEnabled($user, $this->fortress()))->toBeTrue();
    expect($this->manager->getTwoFactorConfirmedAt($user))->not->toBeNull();
});

test('saving a null secret clears the confirmed at timestamp', function () {
    $user = $this->createUser();
    $this->manager->saveTwoFactorSecret($user, $this->fortress(), 'secret');

    $this->manager->saveTwoFactorSecret($user->fresh(), $this->fortress(), null);

    expect($this->manager->hasTwoFactorEnabled($user->fresh(), $this->fortress()))->toBeFalse();
    expect($this->manager->getTwoFactorConfirmedAt($user->fresh()))->toBeNull();
});

test('corrupted secret throws a decryption exception', function () {
    $user = $this->createUser();

    DB::table('users')->where('id', $user->id)->update(['two_factor_secret' => 'not-encrypted-data']);

    $this->expectException(TwoFactorSecretDecryptionException::class);
    $this->expectExceptionMessage('Unable to decrypt the stored two-factor secret.');

    $this->manager->getTwoFactorSecret($user->fresh(), $this->fortress());
});

test('recovery codes are stored hashed and consumable once', function () {
    $user = $this->createUser();

    $this->manager->saveTwoFactorRecoveryCodes($user, $this->fortress(), ['alpha-code', 'beta-code']);

    $stored = DB::table('users')->where('id', $user->id)->value('two_factor_recovery_codes');
    expect($stored)->not->toContain('alpha-code');

    expect($this->manager->getTwoFactorRecoveryCodesCount($user->fresh(), $this->fortress()))->toBe(2);
    expect($this->manager->consumeTwoFactorRecoveryCode($user->fresh(), $this->fortress(), 'alpha-code'))->toBeTrue();
    expect($this->manager->getTwoFactorRecoveryCodesCount($user->fresh(), $this->fortress()))->toBe(1);
    expect($this->manager->consumeTwoFactorRecoveryCode($user->fresh(), $this->fortress(), 'alpha-code'))->toBeFalse();
});

test('can store secret and recovery codes via columns', function () {
    $user = $this->createUser();

    expect($this->manager->canStoreTwoFactorSecret($user))->toBeTrue();
    expect($this->manager->canStoreTwoFactorRecoveryCodes($user))->toBeTrue();
});

test('contract based user stores secret and recovery codes without touching columns', function () {
    $user = new ContractTwoFactorUser(['name' => 'Contract', 'email' => 'contract@example.com', 'password' => 'x']);
    $user->save();

    expect($this->manager->canStoreTwoFactorSecret($user))->toBeTrue();
    expect($this->manager->canStoreTwoFactorRecoveryCodes($user))->toBeTrue();

    $this->manager->saveTwoFactorSecret($user, $this->fortress(), 'contract-secret');
    $this->manager->saveTwoFactorRecoveryCodes($user, $this->fortress(), ['one', 'two']);

    expect($this->manager->getTwoFactorSecret($user, $this->fortress()))->toBe('contract-secret');
    expect($this->manager->hasTwoFactorEnabled($user, $this->fortress()))->toBeTrue();
    // The model is given the hashes of the codes, never the codes themselves.
    expect($user->getTwoFactorRecoveryCodes($this->fortress()))->toHaveCount(2);
    expect($user->getTwoFactorRecoveryCodes($this->fortress()))->not->toContain('one');
    expect($this->manager->consumeTwoFactorRecoveryCode($user, $this->fortress(), 'one'))->toBeTrue();

    // The contract methods are used directly — the DB column stays empty.
    expect(DB::table('users')->where('id', $user->id)->value('two_factor_secret'))->toBeNull();
});

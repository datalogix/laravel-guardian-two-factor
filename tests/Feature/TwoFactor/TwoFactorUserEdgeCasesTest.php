<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\TwoFactor;

use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\Guardian\Testing\Fixtures\OtherConnectionAdmin;
use Datalogix\GuardianTwoFactor\Contracts\CanManageTwoFactorRecoveryCodes;
use Datalogix\GuardianTwoFactor\Contracts\TwoFactorRecoveryCodeAuthenticatable;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TwoFactorUser;
use Datalogix\GuardianTwoFactor\Tests\Concerns\ReadsTheCurrentFortress;
use Datalogix\GuardianTwoFactor\Tests\Fixtures\ContractTwoFactorUser;
use Datalogix\GuardianTwoFactor\Tests\Fixtures\NonModelTwoFactorUser;
use Datalogix\GuardianTwoFactor\Tests\Fixtures\SecretOnlyTwoFactorUser;
use Datalogix\GuardianTwoFactor\Tests\Fixtures\UnconfiguredConnectionUser;
use Illuminate\Contracts\Cache\Lock;
use Illuminate\Contracts\Cache\LockTimeoutException;
use Illuminate\Contracts\Cache\Repository;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Events\TransactionBeginning;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Crypt;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Schema;
use Mockery;

uses(ReadsTheCurrentFortress::class);

beforeEach(function () {
    $this->manager = app(TwoFactorUser::class);
});

function hashed(string $code): string
{
    return 'sha256:'.hash('sha256', strtolower(preg_replace('/[^a-zA-Z0-9]/', '', $code)));
}

test('get two-factor secret accepts a non object user', function () {
    expect($this->manager->getTwoFactorSecret('not-an-object', $this->fortress()))->toBeNull();
});

test('has two-factor enabled is true without a confirmed at column', function () {
    Schema::create('secret_only_users', function ($table) {
        $table->id();
        $table->text('two_factor_secret')->nullable();
    });

    $user = new class extends Model
    {
        protected $table = 'secret_only_users';

        protected $guarded = [];

        public $timestamps = false;
    };
    $user->forceFill(['two_factor_secret' => Crypt::encryptString('a-secret')])->save();

    expect($this->manager->hasTwoFactorEnabled($user, $this->fortress()))->toBeTrue();
    expect($this->manager->getTwoFactorConfirmedAt($user))->toBeNull();
});

test('save two-factor secret returns false when it cannot be stored', function () {
    $user = new \stdClass;

    expect($this->manager->saveTwoFactorSecret($user, $this->fortress(), 'secret'))->toBeFalse();
});

test('save two-factor confirmed at returns false when it cannot be stored', function () {
    $user = new \stdClass;

    expect($this->manager->saveTwoFactorConfirmedAt($user, now()))->toBeFalse();
});

test('consume recovery code returns false when codes cannot be stored', function () {
    $user = new class extends Model
    {
        protected $table = 'guardian_two_factor_trusted_devices';

        protected $guarded = [];
    };

    expect($this->manager->consumeTwoFactorRecoveryCode($user, $this->fortress(), 'any-code'))->toBeFalse();
});

test('consume recovery code returns false for a blank candidate', function () {
    $user = $this->createUser();
    $this->manager->saveTwoFactorRecoveryCodes($user, $this->fortress(), ['alpha-code']);

    expect($this->manager->consumeTwoFactorRecoveryCode($user->fresh(), $this->fortress(), '   '))->toBeFalse();
});

test('a recovery code stored as it is is not accepted', function () {
    // Guardian only stores hashes: a code kept as it is was not stored by it.
    $user = $this->createUser();
    DB::table('users')->where('id', $user->id)->update(['two_factor_recovery_codes' => json_encode(['plain-code'])]);

    expect($this->manager->consumeTwoFactorRecoveryCode($user->fresh(), $this->fortress(), 'plain-code'))->toBeFalse();
});

test('consume recovery code via the contract based non locked path', function () {
    $user = new ContractTwoFactorUser(['name' => 'X', 'email' => 'contract-consume@example.com', 'password' => 'x']);
    $user->save();

    $this->manager->saveTwoFactorRecoveryCodes($user, $this->fortress(), ['alpha-code', 'beta-code']);

    // The model is given the hashes, like the column would keep them.
    expect($user->getTwoFactorRecoveryCodes($this->fortress()))->toBe([hashed('alpha-code'), hashed('beta-code')]);

    expect($this->manager->consumeTwoFactorRecoveryCode($user, $this->fortress(), 'alpha-code'))->toBeTrue();
    expect($user->fresh()->getTwoFactorRecoveryCodes($this->fortress()))->toBe([hashed('beta-code')]);

    expect($this->manager->consumeTwoFactorRecoveryCode($user, $this->fortress(), 'not-a-code'))->toBeFalse();
});

test('a contract based recovery code used by a concurrent request is refused to a copy loaded before', function () {
    $user = new ContractTwoFactorUser(['name' => 'X', 'email' => 'contract-race@example.com', 'password' => 'x']);
    $user->save();
    $this->manager->saveTwoFactorRecoveryCodes($user, $this->fortress(), ['alpha-code', 'beta-code']);

    // Loaded by the other request before this one used the code, and read once, as the challenge does.
    $stale = $user->fresh();
    expect($this->manager->getTwoFactorRecoveryCodesCount($stale, $this->fortress()))->toBe(2);

    expect($this->manager->consumeTwoFactorRecoveryCode($user->fresh(), $this->fortress(), 'alpha-code'))->toBeTrue();
    expect($this->manager->consumeTwoFactorRecoveryCode($stale, $this->fortress(), 'alpha-code'))->toBeFalse();
    expect($this->manager->getTwoFactorRecoveryCodesCount($user->fresh(), $this->fortress()))->toBe(1);
});

test('a contract based recovery code of a user deleted meanwhile is refused', function () {
    $user = new ContractTwoFactorUser(['name' => 'X', 'email' => 'contract-deleted@example.com', 'password' => 'x']);
    $user->save();
    $this->manager->saveTwoFactorRecoveryCodes($user, $this->fortress(), ['alpha-code']);

    $stale = $user->fresh();
    $user->delete();

    expect($this->manager->consumeTwoFactorRecoveryCode($stale, $this->fortress(), 'alpha-code'))->toBeFalse();
});

test('decode stored recovery codes ignores invalid JSON', function () {
    $user = $this->createUser();
    DB::table('users')->where('id', $user->id)->update(['two_factor_recovery_codes' => 'not-json']);

    expect($this->manager->getTwoFactorRecoveryCodesCount($user->fresh(), $this->fortress()))->toBe(0);
});

test('recovery codes skip non string and blank entries', function () {
    $user = $this->createUser();
    DB::table('users')->where('id', $user->id)->update([
        'two_factor_recovery_codes' => json_encode(['', null, 123, 'sha256:abcnotarealmatch', hashed('real-code')]),
    ]);

    expect($this->manager->consumeTwoFactorRecoveryCode($user->fresh(), $this->fortress(), 'real-code'))->toBeTrue();
});

test('save recovery codes returns false when they cannot be stored', function () {
    $user = new class extends Model
    {
        protected $table = 'guardian_two_factor_trusted_devices';

        protected $guarded = [];
    };

    expect($this->manager->saveTwoFactorRecoveryCodes($user, $this->fortress(), ['a-code']))->toBeFalse();
});

test('secret cache key falls back to object ID for non model users', function () {
    $user = new NonModelTwoFactorUser;

    expect($this->manager->hasTwoFactorEnabled($user, $this->fortress()))->toBeTrue();
    expect($this->manager->getTwoFactorSecret($user, $this->fortress()))->toBe('a-secret-value');

    // Twice: the resolved-secret cache is keyed by spl_object_id() for non-models.
    expect($this->manager->getTwoFactorSecret($user, $this->fortress()))->toBe('a-secret-value');
});

test('raw stored recovery codes accepts a non object user', function () {
    expect($this->manager->getTwoFactorRecoveryCodesCount('not-an-object', $this->fortress()))->toBe(0);
});

test('has column reports false and recovers when schema inspection fails', function () {
    $user = new UnconfiguredConnectionUser(['name' => 'X', 'email' => 'bad-conn@example.com', 'password' => 'x']);

    expect($this->manager->canStoreTwoFactorSecret($user))->toBeFalse();
});

test('recovery codes are read from a column cast to an array', function () {
    $user = $this->createUser();
    $this->manager->saveTwoFactorRecoveryCodes($user, $this->fortress(), ['alpha-code', 'beta-code']);

    // An application may cast the column itself, so the value arrives already decoded.
    $casted = $user->fresh()->mergeCasts(['two_factor_recovery_codes' => 'array']);

    expect($this->manager->getTwoFactorRecoveryCodesCount($casted, $this->fortress()))->toBe(2);
});

test('consume recovery code with lock returns false when the row was deleted', function () {
    // The row is deleted before the locked re-fetch.
    $user = $this->createUser();
    $this->manager->saveTwoFactorRecoveryCodes($user, $this->fortress(), ['alpha-code']);

    DB::table('users')->where('id', $user->id)->delete();

    expect($this->manager->consumeTwoFactorRecoveryCode($user, $this->fortress(), 'alpha-code'))->toBeFalse();
});

test('a user that only manages its secret cannot store recovery codes', function () {
    $user = new SecretOnlyTwoFactorUser(['name' => 'X', 'email' => 'secret-only@example.com', 'password' => 'x']);
    $user->forceFill(['id' => 999999]);

    $manager = app(TwoFactorUser::class);
    $fortress = Guardian::getCurrentOrDefaultFortress();

    expect($manager->canStoreTwoFactorSecret($user))->toBeTrue();
    expect($manager->canStoreTwoFactorRecoveryCodes($user))->toBeFalse();
    expect($manager->hasTwoFactorEnabled($user, $fortress))->toBeTrue();
    expect($manager->getTwoFactorRecoveryCodesCount($user, $fortress))->toBe(0);
});

test('a recovery code is consumed in a transaction of the connection of the user', function () {
    config(['database.connections.admins' => ['driver' => 'sqlite', 'database' => ':memory:', 'prefix' => '']]);

    Schema::connection('admins')->create('admins', function ($table) {
        $table->id();
        $table->text('two_factor_recovery_codes')->nullable();
    });

    $admin = new class extends OtherConnectionAdmin
    {
        public $timestamps = false;
    };
    $admin->save();
    $this->manager->saveTwoFactorRecoveryCodes($admin, $this->fortress(), ['recovery-code-1']);

    $connections = [];
    Event::listen(TransactionBeginning::class, function (TransactionBeginning $event) use (&$connections) {
        $connections[] = $event->connectionName;
    });

    expect($this->manager->consumeTwoFactorRecoveryCode($admin, $this->fortress(), 'recovery-code-1'))->toBeTrue();

    // The row is locked for update, which only holds inside a transaction of its own connection.
    expect($connections)->toBe(['admins']);
});

test('recovery codes of a user that cannot log in are consumed without a lock', function () {
    $user = new class implements CanManageTwoFactorRecoveryCodes, TwoFactorRecoveryCodeAuthenticatable
    {
        public array $codes = [];

        public function getTwoFactorRecoveryCodes(Fortress $fortress): array
        {
            return $this->codes;
        }

        public function saveTwoFactorRecoveryCodes(Fortress $fortress, array $codes): void
        {
            $this->codes = $codes;
        }
    };

    $this->manager->saveTwoFactorRecoveryCodes($user, $this->fortress(), ['alpha-code']);

    expect($this->manager->consumeTwoFactorRecoveryCode($user, $this->fortress(), 'alpha-code'))->toBeTrue();
    expect($user->codes)->toBe([]);
});

test('a recovery code is refused when its lock cannot be taken', function () {
    $user = new ContractTwoFactorUser(['name' => 'X', 'email' => 'contract-lock@example.com', 'password' => 'x']);
    $user->save();
    $this->manager->saveTwoFactorRecoveryCodes($user, $this->fortress(), ['alpha-code']);

    $lock = Mockery::mock(Lock::class);
    $lock->shouldReceive('block')->andThrow(new LockTimeoutException);
    $store = Mockery::mock(Repository::class);
    $store->shouldReceive('lock')->andReturn($lock);
    Cache::shouldReceive('store')->andReturn($store);

    expect($this->manager->consumeTwoFactorRecoveryCode($user, $this->fortress(), 'alpha-code'))->toBeFalse();
});

test('only a model with the column keeps a phone', function () {
    $user = new NonModelTwoFactorUser;

    expect($this->manager->getTwoFactorPhone($user))->toBeNull();
    expect($this->manager->saveTwoFactorPhone($user, '+15551234567'))->toBeFalse();
});

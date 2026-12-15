<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature;

use Datalogix\Guardian\Exceptions\TableConfigurationException;
use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\FortressRegistry;
use Datalogix\Guardian\Guardian;
use Datalogix\Guardian\Testing\Fixtures\Admin;
use Datalogix\Guardian\Testing\Fixtures\OtherConnectionAdmin;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\Totp;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TrustedDevices;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TwoFactorChallengeVerifier;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TwoFactorUser;
use Datalogix\GuardianTwoFactor\Tests\Fixtures\SecretManagingAdmin;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use PragmaRX\Google2FA\Google2FA;

use function Orchestra\Testbench\Pest\defineEnvironment;

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [Fortress::make()->basic()->plugin(TwoFactorPlugin::make(rememberOnDevice: true))]);
});

test('the tables can be renamed', function () {
    // An application has one set of tables, and index names are database-wide.
    Schema::drop('guardian_two_factor_trusted_devices');

    config(['guardian-two-factor.tables.trusted_devices' => 'guardian_trusted_devices']);

    [, $trustedDevices] = $this->packageMigrationPaths();
    (require $trustedDevices)->up();

    expect(Schema::hasTable('guardian_trusted_devices'))->toBeTrue();

    $issued = app(TrustedDevices::class)->issue(Guardian::getCurrentOrDefaultFortress(), $this->createUser());

    $this->assertDatabaseHas('guardian_trusted_devices', ['id' => $issued['id']]);

    (require $trustedDevices)->down();

    expect(Schema::hasTable('guardian_trusted_devices'))->toBeFalse();
});

test('the two-factor columns are added to every configured users table', function () {
    Schema::create('admins', function ($table) {
        $table->id();
        $table->string('email');
    });

    config(['guardian.tables.users' => ['users', 'admins']]);

    $migration = require $this->packageMigrationPaths()[0];
    $migration->up();

    $columns = ['two_factor_secret', 'two_factor_recovery_codes', 'two_factor_confirmed_at'];

    expect(Schema::hasColumns('admins', $columns))->toBeTrue();
    expect(Schema::hasColumns('users', $columns))->toBeTrue();

    $migration->down();

    foreach ($columns as $column) {
        $this->assertSame(! $this->dropsColumnsOnRollback(), Schema::hasColumn('admins', $column), "admins.{$column}");
        $this->assertSame(! $this->dropsColumnsOnRollback(), Schema::hasColumn('users', $column), "users.{$column}");
    }
});

test('a missing users table stops the migration before changing any table', function () {
    Schema::create('admins', function ($table) {
        $table->id();
    });

    config(['guardian.tables.users' => ['admins', 'missing_table']]);

    $migration = require $this->packageMigrationPaths()[0];

    try {
        $migration->up();
        $this->fail('The migration ran with a missing users table.');
    } catch (TableConfigurationException $exception) {
        expect($exception->getMessage())->toContain('The users table [missing_table], of `guardian.tables.users`, does not exist');
    }

    expect(Schema::hasColumn('admins', 'two_factor_secret'))->toBeFalse();

    // Rolling back skips the table that is not there.
    $migration->down();
});

test('a pretended migration lists the changes without checking the tables', function () {
    $migration = require $this->packageMigrationPaths()[0];
    // Not by rolling back: SQLite keeps no column comments, so the columns would stay.
    Schema::table('users', fn ($table) => $table->dropColumn(['two_factor_secret', 'two_factor_recovery_codes', 'two_factor_confirmed_at', 'two_factor_phone']));

    $queries = DB::connection()->pretend(fn () => $migration->up());

    $alters = array_filter(array_column($queries, 'query'), fn (string $query): bool => str_starts_with($query, 'alter table'));

    expect(implode("\n", $alters))->toContain('two_factor_secret');
    expect(Schema::hasColumn('users', 'two_factor_secret'))->toBeFalse();
});

test('a users model class puts the two-factor columns on its own connection', function () {
    config(['database.connections.admins' => ['driver' => 'sqlite', 'database' => ':memory:', 'prefix' => '']]);

    Schema::connection('admins')->create('admins', function ($table) {
        $table->id();
    });

    // A table with the same name on the default connection must be left alone.
    Schema::create('admins', function ($table) {
        $table->id();
    });

    config(['guardian.tables.users' => ['users', OtherConnectionAdmin::class]]);

    $migration = require $this->packageMigrationPaths()[0];
    $migration->up();

    $columns = ['two_factor_secret', 'two_factor_recovery_codes', 'two_factor_confirmed_at'];

    expect(Schema::connection('admins')->hasColumns('admins', $columns))->toBeTrue();
    expect(Schema::hasColumn('admins', 'two_factor_secret'))->toBeFalse();

    $migration->down();

    expect(Schema::connection('admins')->hasColumn('admins', 'two_factor_secret'))->toBe(! $this->dropsColumnsOnRollback('admins'));
    expect(Schema::hasColumn('users', 'two_factor_secret'))->toBe(! $this->dropsColumnsOnRollback());
});

test('without configured users tables the models of the two-factor fortresses get the columns', function () {
    $this->app['config']->set('auth.providers.admins', ['driver' => 'eloquent', 'model' => Admin::class]);
    $this->app['config']->set('auth.guards.admin', ['driver' => 'session', 'provider' => 'admins']);

    Schema::create('admins', function ($table) {
        $table->id();
    });

    $registry = new FortressRegistry;
    $registry->register(Fortress::make()->basic()->plugin(TwoFactorPlugin::make()));
    $registry->register(Fortress::make()->admin()->guard('admin')->plugin(TwoFactorPlugin::make()));
    $this->app->instance(FortressRegistry::class, $registry);

    config(['guardian.tables.users' => null]);

    $migration = require $this->packageMigrationPaths()[0];
    $migration->down();
    $migration->up();

    $columns = ['two_factor_secret', 'two_factor_recovery_codes', 'two_factor_confirmed_at'];

    expect(Schema::hasColumns('users', $columns))->toBeTrue();
    expect(Schema::hasColumns('admins', $columns))->toBeTrue();

    $migration->down();

    expect(Schema::hasColumn('users', 'two_factor_secret'))->toBe(! $this->dropsColumnsOnRollback());
    expect(Schema::hasColumn('admins', 'two_factor_secret'))->toBe(! $this->dropsColumnsOnRollback());
});

test('without configured users tables a fortress without two-factor leaves its table alone', function () {
    $this->app['config']->set('auth.providers.admins', ['driver' => 'eloquent', 'model' => Admin::class]);
    $this->app['config']->set('auth.guards.admin', ['driver' => 'session', 'provider' => 'admins']);

    Schema::create('admins', function ($table) {
        $table->id();
    });

    $registry = new FortressRegistry;
    $registry->register(Fortress::make()->basic()->plugin(TwoFactorPlugin::make()));
    $registry->register(Fortress::make()->admin()->guard('admin'));
    $this->app->instance(FortressRegistry::class, $registry);

    config(['guardian.tables.users' => null]);

    $migration = require $this->packageMigrationPaths()[0];
    $migration->down();
    $migration->up();

    expect(Schema::hasColumn('users', 'two_factor_secret'))->toBeTrue();
    expect(Schema::hasColumn('admins', 'two_factor_secret'))->toBeFalse();
});

test('without configured users tables or an eloquent provider the users table gets the columns', function () {
    $this->app['config']->set('auth.providers.database_users', ['driver' => 'database', 'table' => 'users']);
    $this->app['config']->set('auth.guards.database', ['driver' => 'session', 'provider' => 'database_users']);

    $registry = new FortressRegistry;
    $registry->register(Fortress::make()->basic()->guard('database')->plugin(TwoFactorPlugin::make()));
    $this->app->instance(FortressRegistry::class, $registry);

    config(['guardian.tables.users' => null]);

    $migration = require $this->packageMigrationPaths()[0];
    $migration->down();
    $migration->up();

    expect(Schema::hasColumn('users', 'two_factor_secret'))->toBeTrue();
});

test('a missing table of a fortress model names the fortress', function () {
    $this->app['config']->set('auth.providers.admins', ['driver' => 'eloquent', 'model' => Admin::class]);
    $this->app['config']->set('auth.guards.admin', ['driver' => 'session', 'provider' => 'admins']);

    $registry = new FortressRegistry;
    $registry->register(Fortress::make()->admin()->guard('admin')->plugin(TwoFactorPlugin::make()));
    $this->app->instance(FortressRegistry::class, $registry);

    config(['guardian.tables.users' => null]);

    $this->expectException(TableConfigurationException::class);
    $this->expectExceptionMessage('The users table [admins], of the model ['.Admin::class.'] of the fortress [admin], does not exist');

    (require $this->packageMigrationPaths()[0])->up();
});

test('the TOTP issuer can be configured', function () {
    config(['guardian-two-factor.totp_issuer' => 'Acme Admin']);

    $uri = app(Totp::class)->makeOtpAuthUri(app(Totp::class)->generateSecret(), 'user@example.com');

    expect($uri)->toContain(rawurlencode('Acme Admin'));
    expect($uri)->not->toContain(rawurlencode(config('app.name')));
});

test('an empty TOTP issuer falls back to the app name', function () {
    config(['guardian-two-factor.totp_issuer' => '']);

    $uri = app(Totp::class)->makeOtpAuthUri(app(Totp::class)->generateSecret(), 'user@example.com');

    expect($uri)->toContain(rawurlencode(config('app.name')));
});

test('the security counters use the configured cache store', function () {
    config([
        'cache.stores.guardian' => ['driver' => 'array'],
        'guardian.cache_store' => 'guardian',
    ]);

    $fortress = Guardian::getCurrentOrDefaultFortress();
    $secret = app(Totp::class)->generateSecret();
    $user = $this->createUser();
    app(TwoFactorUser::class)->saveTwoFactorSecret($user, $fortress, $secret);

    $code = app(Google2FA::class)->getCurrentOtp($secret);

    expect(app(TwoFactorChallengeVerifier::class)->verify($user->fresh(), $fortress, $code)->isValid())->toBeTrue();

    $lastUsed = app(TwoFactorChallengeVerifier::class)->replayCacheKey($user, $secret);

    expect(Cache::store('guardian')->get($lastUsed))->not->toBeNull();
    expect(Cache::store()->get($lastUsed))->toBeNull();
});

test('guardians tables can live on another connection', function () {
    config([
        'database.connections.guardian' => ['driver' => 'sqlite', 'database' => ':memory:', 'prefix' => ''],
        'guardian.database_connection' => 'guardian',
    ]);

    [, $trustedDevices] = $this->packageMigrationPaths();
    (require $trustedDevices)->up();

    expect(Schema::connection('guardian')->hasTable('guardian_two_factor_trusted_devices'))->toBeTrue();

    $issued = app(TrustedDevices::class)->issue(Guardian::getCurrentOrDefaultFortress(), $this->createUser());

    expect(DB::connection('guardian')->table('guardian_two_factor_trusted_devices')->where('id', $issued['id'])->count())->toBe(1);
    $this->assertDatabaseCount('guardian_two_factor_trusted_devices', 0);

    (require $trustedDevices)->down();

    expect(Schema::connection('guardian')->hasTable('guardian_two_factor_trusted_devices'))->toBeFalse();
    expect(Schema::hasTable('guardian_two_factor_trusted_devices'))->toBeTrue();
});

test('the two-factor columns can be renamed', function () {
    config(['guardian-two-factor.columns' => [
        'secret' => 'guardian_two_factor_secret',
        'recovery_codes' => 'guardian_two_factor_recovery_codes',
        'confirmed_at' => 'guardian_two_factor_confirmed_at',
    ]]);

    $migration = require $this->packageMigrationPaths()[0];
    $migration->up();

    $columns = ['guardian_two_factor_secret', 'guardian_two_factor_recovery_codes', 'guardian_two_factor_confirmed_at'];

    expect(Schema::hasColumns('users', $columns))->toBeTrue();

    $fortress = Guardian::getCurrentOrDefaultFortress();
    $twoFactorUser = app(TwoFactorUser::class);
    $user = $this->createUser();

    $twoFactorUser->saveTwoFactorSecret($user, $fortress, 'a-secret');
    $twoFactorUser->saveTwoFactorRecoveryCodes($user, $fortress, ['recovery-code-1']);

    $row = DB::table('users')->find($user->getKey());

    expect($row->guardian_two_factor_secret)->not->toBeNull();
    expect($row->guardian_two_factor_recovery_codes)->not->toBeNull();
    expect($row->guardian_two_factor_confirmed_at)->not->toBeNull();
    expect($row->two_factor_secret)->toBeNull();
    expect($row->two_factor_recovery_codes)->toBeNull();

    $user = $user->fresh();

    expect($twoFactorUser->getTwoFactorSecret($user, $fortress))->toBe('a-secret');
    expect($twoFactorUser->hasTwoFactorEnabled($user, $fortress))->toBeTrue();
    expect($twoFactorUser->consumeTwoFactorRecoveryCode($user, $fortress, 'recovery-code-1'))->toBeTrue();

    $migration->down();

    foreach ($columns as $column) {
        $this->assertSame(! $this->dropsColumnsOnRollback(), Schema::hasColumn('users', $column), "users.{$column}");
    }

    expect(Schema::hasColumn('users', 'two_factor_secret'))->toBeTrue();
});

test('a model that keeps its secret itself gets no secret column', function () {
    Schema::create('secret_managing_admins', fn ($table) => $table->id());
    config(['guardian.tables.users' => [SecretManagingAdmin::class]]);

    $migration = require $this->packageMigrationPaths()[0];
    $migration->up();

    expect(Schema::hasColumn('secret_managing_admins', 'two_factor_secret'))->toBeFalse();
    expect(Schema::hasColumns('secret_managing_admins', ['two_factor_recovery_codes', 'two_factor_confirmed_at']))->toBeTrue();

    $migration->down();

    expect(Schema::getColumnListing('secret_managing_admins'))->toBe($this->dropsColumnsOnRollback() ? ['id'] : ['id', 'two_factor_recovery_codes', 'two_factor_confirmed_at', 'two_factor_phone']);
});

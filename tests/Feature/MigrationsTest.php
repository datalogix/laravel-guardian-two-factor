<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature;

use Datalogix\Guardian\Exceptions\TableConfigurationException;
use Illuminate\Support\Facades\Schema;

const TWO_FACTOR_COLUMNS = ['two_factor_secret', 'two_factor_recovery_codes', 'two_factor_confirmed_at', 'two_factor_phone'];

function migrate(string $direction): void
{
    $paths = array_slice(test()->packageMigrationPaths(), 0, 2);

    foreach ($direction === 'down' ? array_reverse($paths) : $paths as $path) {
        (require $path)->{$direction}();
    }
}

function assertMigrated(bool $migrated): void
{
    foreach (TWO_FACTOR_COLUMNS as $column) {
        test()->assertSame($migrated, Schema::hasColumn('users', $column), "users.{$column}");
    }

    test()->assertSame($migrated, Schema::hasTable('guardian_two_factor_trusted_devices'));
}

test('rolling back removes what they added and nothing else', function () {
    assertMigrated(true);

    migrate('down');

    foreach (TWO_FACTOR_COLUMNS as $column) {
        $this->assertSame(! $this->dropsColumnsOnRollback(), Schema::hasColumn('users', $column), "users.{$column}");
    }

    expect(Schema::hasTable('guardian_two_factor_trusted_devices'))->toBeFalse();
    expect(Schema::hasColumns('users', ['id', 'name', 'email', 'password']))->toBeTrue();
});

test('they run again after a rollback', function () {
    migrate('down');
    migrate('up');

    assertMigrated(true);
    $this->createUser(['two_factor_secret' => 'secret']);
});

test('running them twice changes nothing', function () {
    migrate('up');

    assertMigrated(true);
});

test('a table of the application with the same name is not taken over', function (string $table, int $migration) {
    Schema::drop($table);
    Schema::create($table, fn ($blueprint) => $blueprint->id());

    $this->expectException(TableConfigurationException::class);
    $this->expectExceptionMessage("[{$table}] table already exists but is missing the columns [fortress_id]");

    (require $this->packageMigrationPaths()[$migration])->up();
})->with([
    'trusted devices' => ['guardian_two_factor_trusted_devices', 1],
]);

test('the user keys are kept as strings for uuids and ulids', function () {
    expect(['varchar', 'string', 'text'])->toContain(Schema::getColumnType('guardian_two_factor_trusted_devices', 'authenticatable_id'));
});

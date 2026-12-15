<?php

use Datalogix\Guardian\Support\Database\GuardianColumns;
use Datalogix\Guardian\Support\Database\UserTables;
use Datalogix\GuardianTwoFactor\Contracts\CanManageTwoFactorAuthentication;
use Datalogix\GuardianTwoFactor\Contracts\CanManageTwoFactorRecoveryCodes;
use Datalogix\GuardianTwoFactor\Contracts\TwoFactorAuthenticatable;
use Datalogix\GuardianTwoFactor\Contracts\TwoFactorRecoveryCodeAuthenticatable;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TwoFactorUser;
use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        [$secret, $recoveryCodes, $confirmedAt, $phone] = $this->columns();

        $tables = UserTables::of(__FILE__);

        // Fail on a missing table, or the migration would be marked as run without any column.
        UserTables::ensureExist($tables);

        foreach ($tables as [$connection, $tableName, , $model]) {
            $schema = Schema::connection($connection);

            // A model that reads and saves them itself, through the contracts, keeps them elsewhere; a table named in
            // `guardian.tables.users` has no model to tell, so it gets them all.
            $columns = array_filter([
                $secret => ! $this->storesItself($model, TwoFactorAuthenticatable::class, CanManageTwoFactorAuthentication::class),
                $recoveryCodes => ! $this->storesItself($model, TwoFactorRecoveryCodeAuthenticatable::class, CanManageTwoFactorRecoveryCodes::class),
                $confirmedAt => true,
                $phone => true,
            ]);

            $schema->table($tableName, function (Blueprint $table) use ($schema, $tableName, $columns, $confirmedAt, $phone): void {
                $after = $schema->hasColumn($tableName, 'password') ? 'password' : null;

                foreach (array_keys($columns) as $name) {
                    if (! $schema->hasColumn($tableName, $name)) {
                        $column = GuardianColumns::mark(match ($name) {
                            $confirmedAt => $table->timestamp($name)->nullable(),
                            $phone => $table->string($name, 16)->nullable(),
                            default => $table->text($name)->nullable(),
                        });

                        if ($after !== null) {
                            $column->after($after);
                        }
                    }

                    $after = $name;
                }
            });
        }
    }

    public function down(): void
    {
        [$secret, $recoveryCodes, $confirmedAt, $phone] = $this->columns();

        foreach (UserTables::of(__FILE__) as [$connection, $tableName, , $model]) {
            $schema = Schema::connection($connection);

            if (! $schema->hasTable($tableName)) {
                continue;
            }

            $columns = GuardianColumns::marked($schema, $tableName, array_keys(array_filter([
                $secret => ! $this->storesItself($model, TwoFactorAuthenticatable::class, CanManageTwoFactorAuthentication::class),
                $recoveryCodes => ! $this->storesItself($model, TwoFactorRecoveryCodeAuthenticatable::class, CanManageTwoFactorRecoveryCodes::class),
                $confirmedAt => true,
                $phone => true,
            ])));

            if ($columns !== []) {
                $schema->table($tableName, fn (Blueprint $table) => $table->dropColumn($columns));
            }
        }
    }

    /**
     * @return array{0: string, 1: string, 2: string, 3: string}
     */
    protected function columns(): array
    {
        $twoFactorUser = app(TwoFactorUser::class);

        return [
            $twoFactorUser->getSecretColumn(),
            $twoFactorUser->getRecoveryCodesColumn(),
            $twoFactorUser->getConfirmedAtColumn(),
            $twoFactorUser->getPhoneColumn(),
        ];
    }

    protected function storesItself(?string $model, string $readContract, string $saveContract): bool
    {
        return $model !== null && is_a($model, $readContract, true) && is_a($model, $saveContract, true);
    }
};

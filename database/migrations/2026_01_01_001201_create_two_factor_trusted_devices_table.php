<?php

use Datalogix\Guardian\Support\Database\GuardianTables;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TrustedDevices;
use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function getConnection(): ?string
    {
        return app(TrustedDevices::class)->connectionName();
    }

    public function up(): void
    {
        $schema = Schema::connection($this->getConnection());
        $tableName = app(TrustedDevices::class)->table();

        if (GuardianTables::isAlreadyCreated($schema, $tableName, [
            'fortress_id', 'auth_guard', 'authenticatable_type', 'authenticatable_id',
            'name', 'ip_address', 'user_agent', 'token_hash', 'last_used_at',
            'expires_at', 'revoked_at',
        ])) {
            return;
        }

        $schema->create($tableName, function (Blueprint $table): void {
            $table->id();
            $table->string('fortress_id', 20);
            $table->string('auth_guard', 20);
            // A string: the keys of the user may be UUIDs or ULIDs, not only integers.
            $table->string('authenticatable_type');
            $table->string('authenticatable_id', 64);
            $table->index(['authenticatable_type', 'authenticatable_id'], 'guardian_two_factor_authenticatable_idx');
            $table->string('name')->nullable();
            $table->string('ip_address', 45)->nullable();
            $table->text('user_agent')->nullable();
            $table->string('token_hash', 64)->unique();
            $table->timestamp('last_used_at')->nullable();
            $table->timestamp('expires_at')->nullable()->index();
            $table->timestamp('revoked_at')->nullable()->index();
            $table->timestamps();

            $table->index(['fortress_id', 'auth_guard', 'authenticatable_type', 'authenticatable_id'], 'guardian_two_factor_lookup');
        });
    }

    public function down(): void
    {
        Schema::connection($this->getConnection())->dropIfExists(app(TrustedDevices::class)->table());
    }
};

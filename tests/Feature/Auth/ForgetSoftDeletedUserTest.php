<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\Auth;

use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\GuardianPluginKit\Testing\Fixtures\SoftDeletingUser;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TrustedDevices;
use Datalogix\GuardianTwoFactor\Tests\TestCase;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Schema;

class ForgetSoftDeletedUserTest extends TestCase
{
    protected function fortresses(): array
    {
        return [Fortress::make()->basic()->plugin(TwoFactorPlugin::make(rememberOnDevice: true))];
    }

    protected function getEnvironmentSetUp($app): void
    {
        parent::getEnvironmentSetUp($app);

        $app['config']->set('auth.providers.users.model', SoftDeletingUser::class);
    }

    protected function setUp(): void
    {
        parent::setUp();

        Schema::table('users', fn (Blueprint $table) => $table->softDeletes());
    }

    protected function userWithEverythingKept(): SoftDeletingUser
    {
        $user = SoftDeletingUser::create(['name' => 'Jane', 'email' => 'jane@example.com', 'password' => Hash::make('secret')]);

        app(TrustedDevices::class)->issue(Guardian::getCurrentOrDefaultFortress(), $user);

        return $user;
    }

    protected function rowsIn(string $table): int
    {
        return DB::table($table)->count();
    }

    public function test_a_soft_deleted_user_loses_its_provider_tokens_and_old_passwords_only(): void
    {
        $user = $this->userWithEverythingKept();

        $user->delete();

        $this->assertSame(1, $this->rowsIn('two_factor_trusted_devices'));
    }

    public function test_a_force_deleted_user_is_forgotten(): void
    {
        $user = $this->userWithEverythingKept();

        $user->forceDelete();

        $this->assertSame(0, $this->rowsIn('two_factor_trusted_devices'));
    }
}

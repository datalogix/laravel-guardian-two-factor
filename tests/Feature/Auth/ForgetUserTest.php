<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\Auth;

use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TrustedDevices;
use Datalogix\GuardianTwoFactor\Tests\TestCase;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Support\Facades\DB;

class ForgetUserTest extends TestCase
{
    protected const TABLES = ['two_factor_trusted_devices'];

    protected function fortresses(): array
    {
        return [Fortress::make()->basic()->plugin(TwoFactorPlugin::make(rememberOnDevice: true))];
    }

    protected function getEnvironmentSetUp($app): void
    {
        parent::getEnvironmentSetUp($app);

        if ($this->name() === 'test_the_config_turns_it_off') {
            $app['config']->set('guardian.forget_deleted_users', false);
        }
    }

    protected function keptAbout($user): void
    {
        app(TrustedDevices::class)->issue(Guardian::getCurrentOrDefaultFortress(), $user);
    }

    protected function rowsOf($user): array
    {
        return collect(static::TABLES)
            ->mapWithKeys(fn ($table) => [$table => DB::table($table)->where('authenticatable_id', (string) $user->getKey())->count()])
            ->all();
    }

    public function test_forget_user_deletes_what_guardian_keeps_about_the_user_only(): void
    {
        $user = $this->createUser();
        $other = $this->createUser();
        $this->keptAbout($user);
        $this->keptAbout($other);

        Guardian::forgetUser($user);

        $this->assertSame(array_fill_keys(static::TABLES, 0), $this->rowsOf($user));
        $this->assertSame(array_fill_keys(static::TABLES, 1), $this->rowsOf($other));
    }

    public function test_deleting_the_user_forgets_it(): void
    {
        $user = $this->createUser();
        $this->keptAbout($user);

        $user->delete();

        $this->assertSame(array_fill_keys(static::TABLES, 0), $this->rowsOf($user));
    }

    public function test_the_config_turns_it_off(): void
    {
        $user = $this->createUser();
        $this->keptAbout($user);

        $user->delete();

        $this->assertSame(array_fill_keys(static::TABLES, 1), $this->rowsOf($user));
    }
}

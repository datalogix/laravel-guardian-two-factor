<?php

namespace Datalogix\GuardianTwoFactor\Tests;

use Datalogix\GuardianPluginKit\Support\SessionState;
use Datalogix\GuardianPluginKit\Testing\TestCase as GuardianTestCase;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\DeliveredCodes;
use Datalogix\GuardianTwoFactor\Tests\Fixtures\RecordingDeliveredCodes;
use Datalogix\GuardianTwoFactor\TwoFactorServiceProvider;
use PragmaRX\Google2FA\Google2FA;

/**
 * Guardian's own test case, with the plugin installed.
 */
abstract class TestCase extends GuardianTestCase
{
    protected function setUp(): void
    {
        parent::setUp();

        $this->app->singleton(DeliveredCodes::class, fn ($app) => new RecordingDeliveredCodes($app->make(SessionState::class)));
    }

    protected function getPackageProviders($app): array
    {
        return [...parent::getPackageProviders($app), TwoFactorServiceProvider::class];
    }

    protected function getEnvironmentSetUp($app): void
    {
        if ($this->usesFixtureViews()) {
            $app['view']->prependNamespace('guardian', __DIR__.'/Fixtures/views/guardian');
        }

        parent::getEnvironmentSetUp($app);
    }

    protected function packageMigrationPaths(): array
    {
        $base = dirname(__DIR__).'/database/migrations';

        return [
            "{$base}/2026_01_01_000000_add_two_factor_columns_to_users_table.php",
            "{$base}/2026_01_01_000001_create_two_factor_trusted_devices_table.php",
            ...parent::packageMigrationPaths(),
        ];
    }

    /**
     * The code of the next step: the one of this step was claimed by enabling two-factor.
     */
    protected function nextOtp(string $secret): string
    {
        $google2fa = app(Google2FA::class);

        return $google2fa->oathTotp($secret, $google2fa->getTimestamp() + 1);
    }

    /**
     * The last two-factor code sent by e-mail or SMS.
     */
    protected function lastDeliveredCode(): ?string
    {
        return app(DeliveredCodes::class)->lastIssued;
    }
}

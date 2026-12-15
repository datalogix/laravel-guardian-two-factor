<?php

namespace Datalogix\GuardianTwoFactor\Tests;

use Datalogix\Guardian\Support\Session\SessionState;
use Datalogix\Guardian\Testing\TestCase as GuardianTestCase;
use Datalogix\GuardianDevices\DevicesServiceProvider;
use Datalogix\GuardianTwoFactor\Notifications\TwoFactorSmsCodeNotification;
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

    protected function tearDown(): void
    {
        TwoFactorSmsCodeNotification::vonageMessageUsing(null);

        parent::tearDown();
    }

    protected function getPackageProviders($app): array
    {
        return [...parent::getPackageProviders($app), DevicesServiceProvider::class, TwoFactorServiceProvider::class];
    }

    protected function fixtureViewPaths(): array
    {
        return [__DIR__.'/Fixtures/views/guardian'];
    }

    protected function packageMigrationPaths(): array
    {
        return [...$this->migrationsIn(dirname(__DIR__).'/database/migrations'), ...parent::packageMigrationPaths()];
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
        /** @var RecordingDeliveredCodes $codes */
        $codes = app(DeliveredCodes::class);

        return $codes->lastIssued;
    }
}

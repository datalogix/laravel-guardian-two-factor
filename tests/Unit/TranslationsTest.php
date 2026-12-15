<?php

namespace Datalogix\GuardianTwoFactor\Tests\Unit;

use Datalogix\Guardian\Testing\Concerns\ChecksPageTranslations;
use PHPUnit\Framework\TestCase;

class TranslationsTest extends TestCase
{
    use ChecksPageTranslations;

    protected static function packagePath(): string
    {
        return dirname(__DIR__, 2);
    }

    protected static function knownPageLines(): array
    {
        return ['Remember this device for :days days'];
    }

    protected static function knownViewLines(): array
    {
        return ['Enter the code from your authenticator app.'];
    }

    protected static function knownPhpLines(): array
    {
        return ['Your two-factor authentication could not be verified. Please contact support.'];
    }
}

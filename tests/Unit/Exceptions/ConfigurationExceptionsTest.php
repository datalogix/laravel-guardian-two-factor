<?php

namespace Datalogix\GuardianTwoFactor\Tests\Unit\Exceptions;

use Datalogix\Guardian\Exceptions\GuardianException;
use Datalogix\GuardianTwoFactor\Exceptions\TwoFactorSecretDecryptionException;
use PHPUnit\Framework\TestCase;

class ConfigurationExceptionsTest extends TestCase
{
    public function test_two_factor_secret_decryption_exception(): void
    {
        $exception = new TwoFactorSecretDecryptionException('boom');

        $this->assertInstanceOf(GuardianException::class, $exception);
        $this->assertSame('boom', $exception->getMessage());
    }
}

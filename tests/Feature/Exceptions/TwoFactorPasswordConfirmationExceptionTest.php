<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\Exceptions;

use Datalogix\Guardian\Exceptions\PasswordConfirmationException;
use Datalogix\GuardianTwoFactor\Exceptions\TwoFactorPasswordConfirmationException;
use Datalogix\GuardianTwoFactor\Tests\TestCase;
use PHPUnit\Framework\Attributes\DataProvider;

class TwoFactorPasswordConfirmationExceptionTest extends TestCase
{
    public static function messageFactories(): array
    {
        return [
            'requiredForEnablingTwoFactor' => ['requiredForEnablingTwoFactor', 'Please confirm your password before enabling two-factor authentication.'],
            'requiredForDisablingTwoFactor' => ['requiredForDisablingTwoFactor', 'Please confirm your password before disabling two-factor authentication.'],
            'requiredForRegeneratingRecoveryCodes' => ['requiredForRegeneratingRecoveryCodes', 'Please confirm your password before regenerating two-factor recovery codes.'],
        ];
    }

    #[DataProvider('messageFactories')]
    public function test_static_factories_carry_a_password_error(string $factory, string $message): void
    {
        $exception = TwoFactorPasswordConfirmationException::{$factory}();

        $this->assertInstanceOf(PasswordConfirmationException::class, $exception);
        $this->assertSame([$message], $exception->errors()['password']);
    }
}

<?php

namespace Datalogix\GuardianTwoFactor\Exceptions;

use Datalogix\Guardian\Exceptions\PasswordConfirmationException;

class TwoFactorPasswordConfirmationException extends PasswordConfirmationException
{
    public static function requiredForEnablingTwoFactor(): static
    {
        return static::withMessages([
            'password' => [__('Please confirm your password before enabling two-factor authentication.')],
        ]);
    }

    public static function requiredForDisablingTwoFactor(): static
    {
        return static::withMessages([
            'password' => [__('Please confirm your password before disabling two-factor authentication.')],
        ]);
    }

    public static function requiredForRegeneratingRecoveryCodes(): static
    {
        return static::withMessages([
            'password' => [__('Please confirm your password before regenerating two-factor recovery codes.')],
        ]);
    }
}

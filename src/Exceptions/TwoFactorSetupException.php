<?php

namespace Datalogix\GuardianTwoFactor\Exceptions;

use Datalogix\Guardian\Exceptions\Concerns\HasRateLimitedMessage;
use Illuminate\Validation\ValidationException;

class TwoFactorSetupException extends ValidationException
{
    use HasRateLimitedMessage;

    public static function invalidCode(): static
    {
        return static::failed();
    }

    public static function missingPendingSecret(): static
    {
        return static::failed();
    }

    public static function unsupportedUser(): static
    {
        return static::withMessages(['code' => [__('Two-factor authentication is not available for your account.')]]);
    }

    public static function invalidPhone(): static
    {
        return static::withMessages(['phone' => [__('Enter a valid mobile number, with the country code.')]]);
    }

    public static function unableToStorePhone(): static
    {
        return static::withMessages(['phone' => [__('We could not save your mobile number, so two-factor authentication by SMS is not available. Please try again later.')]]);
    }

    public static function alreadyEnabled(): static
    {
        return static::withMessages(['code' => [__('Two-factor authentication was enabled for this account meanwhile. Log in again.')]]);
    }

    public static function requiredByFortress(): static
    {
        return static::withMessages(['code' => [__('Two-factor authentication is required for your account, so it cannot be disabled.')]]);
    }

    public static function unableToStoreSecret(): static
    {
        return static::withMessages(['code' => [__('We could not save your two-factor settings. Please try again later.')]]);
    }

    protected static function failed(): static
    {
        return static::withMessages(['code' => [__('auth.failed')]]);
    }

    public static function invalidAccountLabel(): static
    {
        return static::withMessages([
            'code' => [__('Could not determine a valid account label for two-factor setup.')],
        ]);
    }

    public static function rateLimited(int $seconds): static
    {
        return static::withRateLimitedMessage('code', $seconds);
    }
}

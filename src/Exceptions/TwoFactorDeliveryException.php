<?php

namespace Datalogix\GuardianTwoFactor\Exceptions;

use Datalogix\GuardianTwoFactor\Enums\TwoFactorMethod;
use Illuminate\Validation\ValidationException;

class TwoFactorDeliveryException extends ValidationException
{
    public static function unavailableMethod(TwoFactorMethod $method): static
    {
        if ($method === TwoFactorMethod::Sms) {
            return static::withMessages([
                'code' => [__("We can't send codes by SMS right now. Please contact support.")],
            ]);
        }

        return static::withMessages([
            'code' => [__('Two-factor delivery is not configured for method: :method', ['method' => $method->value])],
        ]);
    }

    public static function missingRecipient(TwoFactorMethod $method): static
    {
        return static::withMessages([
            'code' => [__('Could not determine a recipient for two-factor method: :method', ['method' => $method->value])],
        ]);
    }
}

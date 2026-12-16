<?php

namespace Datalogix\GuardianTwoFactor\Exceptions;

use Datalogix\Guardian\Exceptions\ConfigurationException;
use Datalogix\GuardianTwoFactor\Enums\TwoFactorMethod;

class TwoFactorConfigurationException extends ConfigurationException
{
    public static function unknownMethod(string $fortressId, string $method): self
    {
        $methods = implode(', ', array_column(TwoFactorMethod::cases(), 'value'));

        return new self("The fortress [{$fortressId}] asks for the two-factor method [{$method}], which is not one of: {$methods}.");
    }

    public static function invalidPhoneCountryCode(string $fortressId, string $code): self
    {
        return new self("The fortress [{$fortressId}] takes [{$code}] as the country calling code of the numbers typed without one, which is not a country calling code, like 55.");
    }

    public static function invalidResendDecaySeconds(string $fortressId, int $seconds): self
    {
        return new self("The fortress [{$fortressId}] counts the two-factor codes sent over [{$seconds}] seconds, which must be at least 1. To turn the limit off, use `false` in the `...ResendMaxAttempts` option.");
    }

    public static function smsWithoutChannel(string $fortressId): self
    {
        return new self("The fortress [{$fortressId}] sends two-factor codes by SMS, but has nothing to send them with. Install `laravel/vonage-notification-channel` or give `sendSmsCodeUsing` to `TwoFactorPlugin::make()`.");
    }

    public static function setupWithoutChallenge(string $fortressId): self
    {
        return new self(
            "The fortress [{$fortressId}] lets users turn two-factor on (its setup page), but its challenge ".
            'page is off (`twoFactorChallenge: false`), so they would never be asked for a code. '.
            'Either turn the challenge on or turn the setup off too (`twoFactorSetup: false`).'
        );
    }

    public static function emailWithEmailLogin(string $fortressId): self
    {
        return new self(
            "The fortress [{$fortressId}] sends two-factor codes by e-mail and also lets users log in by e-mail, so ".
            'whoever reads the inbox would pass both factors. Use another method (`method: \'totp\'` or `\'sms\'`) or '.
            'remove the e-mail login plugin.'
        );
    }
}

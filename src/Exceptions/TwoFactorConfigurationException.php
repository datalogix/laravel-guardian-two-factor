<?php

namespace Datalogix\GuardianTwoFactor\Exceptions;

use Datalogix\Guardian\Exceptions\GuardianException;
use Datalogix\GuardianTwoFactor\Enums\TwoFactorMethod;

class TwoFactorConfigurationException extends GuardianException
{
    public static function unknownMethod(string $fortressId, string $method): static
    {
        $methods = implode(', ', array_column(TwoFactorMethod::cases(), 'value'));

        return new static("The Fortress [{$fortressId}] asks for the two-factor method [{$method}], which is not one of: {$methods}.");
    }

    public static function setupWithoutChallenge(string $fortressId): static
    {
        return new static(
            "The Fortress [{$fortressId}] lets users turn two-factor on (its setup route), but its challenge ".
            'route is disabled (`challengeRouteAction: false`), so they would never be asked for a code. '.
            'Either enable the challenge or disable the setup too (`setupRouteAction: false`).'
        );
    }
}

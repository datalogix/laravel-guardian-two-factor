<?php

namespace Datalogix\GuardianTwoFactor\Http\Middleware;

use Datalogix\Guardian\Http\Middleware\EnsurePendingAuthenticationStep;

class EnsureTwoFactorChallengeAccess extends EnsurePendingAuthenticationStep
{
    protected function stepName(): string
    {
        return 'two-factor-challenge';
    }
}

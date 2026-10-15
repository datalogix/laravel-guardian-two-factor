<?php

namespace Datalogix\GuardianTwoFactor\Http\Middleware;

use Datalogix\GuardianPluginKit\Http\Middleware\EnsurePendingAuthStepAccess;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\PendingTwoFactorChallengeStep;

class EnsureTwoFactorChallengeAccess extends EnsurePendingAuthStepAccess
{
    public function __construct(PendingTwoFactorChallengeStep $step)
    {
        parent::__construct($step);
    }
}

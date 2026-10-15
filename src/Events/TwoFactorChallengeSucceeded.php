<?php

namespace Datalogix\GuardianTwoFactor\Events;

use Datalogix\Guardian\Fortress;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Foundation\Events\Dispatchable;

class TwoFactorChallengeSucceeded
{
    use Dispatchable;

    public function __construct(
        public readonly Fortress $fortress,
        public readonly Model $user,
        public readonly bool $usedRecoveryCode = false,
    ) {}
}

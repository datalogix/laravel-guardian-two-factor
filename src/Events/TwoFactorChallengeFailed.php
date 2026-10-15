<?php

namespace Datalogix\GuardianTwoFactor\Events;

use Datalogix\Guardian\Fortress;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Foundation\Events\Dispatchable;

class TwoFactorChallengeFailed
{
    use Dispatchable;

    public function __construct(
        public readonly Fortress $fortress,
        public readonly ?Model $user,
        /** `invalid-code`, `rate-limited` or `not-pending`. */
        public readonly string $reason,
    ) {}
}

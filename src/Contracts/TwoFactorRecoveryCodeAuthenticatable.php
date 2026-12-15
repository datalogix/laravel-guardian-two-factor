<?php

namespace Datalogix\GuardianTwoFactor\Contracts;

use Datalogix\Guardian\Fortress;

interface TwoFactorRecoveryCodeAuthenticatable
{
    /**
     * A code is used up under a lock on a copy of the model loaded again from the database (`fresh()`), so these must
     * come from that copy or from where they are kept: never from a cache that outlives it, which could still hold a
     * code another request has used.
     *
     * @return array<int, string> hashed
     */
    public function getTwoFactorRecoveryCodes(Fortress $fortress): array;
}

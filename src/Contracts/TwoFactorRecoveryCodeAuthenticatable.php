<?php

namespace Datalogix\GuardianTwoFactor\Contracts;

use Datalogix\Guardian\Fortress;

interface TwoFactorRecoveryCodeAuthenticatable
{
    /**
     * @return array<int, string> hashed
     */
    public function getTwoFactorRecoveryCodes(Fortress $fortress): array;
}

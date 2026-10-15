<?php

namespace Datalogix\GuardianTwoFactor\Tests\Fixtures;

use Datalogix\Guardian\Fortress;
use Datalogix\GuardianPluginKit\Testing\Fixtures\User;
use Datalogix\GuardianTwoFactor\Contracts\CanManageTwoFactorAuthentication;
use Datalogix\GuardianTwoFactor\Contracts\CanManageTwoFactorRecoveryCodes;
use Datalogix\GuardianTwoFactor\Contracts\TwoFactorAuthenticatable;
use Datalogix\GuardianTwoFactor\Contracts\TwoFactorRecoveryCodeAuthenticatable;

class ContractTwoFactorUser extends User implements CanManageTwoFactorAuthentication, CanManageTwoFactorRecoveryCodes, TwoFactorAuthenticatable, TwoFactorRecoveryCodeAuthenticatable
{
    protected ?string $contractSecret = null;

    protected array $contractRecoveryCodes = [];

    public function hasTwoFactorEnabled(Fortress $fortress): bool
    {
        return filled($this->contractSecret);
    }

    public function getTwoFactorSecret(Fortress $fortress): ?string
    {
        return $this->contractSecret;
    }

    public function saveTwoFactorSecret(Fortress $fortress, ?string $secret): void
    {
        $this->contractSecret = $secret;
    }

    public function getTwoFactorRecoveryCodes(Fortress $fortress): array
    {
        return $this->contractRecoveryCodes;
    }

    public function saveTwoFactorRecoveryCodes(Fortress $fortress, array $codes): void
    {
        $this->contractRecoveryCodes = $codes;
    }
}

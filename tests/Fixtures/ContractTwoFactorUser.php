<?php

namespace Datalogix\GuardianTwoFactor\Tests\Fixtures;

use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Testing\Fixtures\User;
use Datalogix\GuardianTwoFactor\Contracts\CanManageTwoFactorAuthentication;
use Datalogix\GuardianTwoFactor\Contracts\CanManageTwoFactorRecoveryCodes;
use Datalogix\GuardianTwoFactor\Contracts\TwoFactorAuthenticatable;
use Datalogix\GuardianTwoFactor\Contracts\TwoFactorRecoveryCodeAuthenticatable;

class ContractTwoFactorUser extends User implements CanManageTwoFactorAuthentication, CanManageTwoFactorRecoveryCodes, TwoFactorAuthenticatable, TwoFactorRecoveryCodeAuthenticatable
{
    protected ?string $contractSecret = null;

    /**
     * @var array<string, array<int, string>>
     */
    protected array $loadedRecoveryCodes = [];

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
        // Loaded once per copy of the model, like a relation: a copy loaded before another one saved keeps the old codes.
        return $this->loadedRecoveryCodes[$fortress->getId()] ??= cache()->get($this->recoveryCodesKey($fortress), []);
    }

    public function saveTwoFactorRecoveryCodes(Fortress $fortress, array $codes): void
    {
        cache()->forever($this->recoveryCodesKey($fortress), $codes);
        $this->loadedRecoveryCodes[$fortress->getId()] = $codes;
    }

    /**
     * Kept outside the model, like a table of their own, so a fresh copy of the model reads what another one saved.
     */
    protected function recoveryCodesKey(Fortress $fortress): string
    {
        return 'contract-recovery-codes.'.$fortress->getId().'.'.$this->getKey();
    }
}

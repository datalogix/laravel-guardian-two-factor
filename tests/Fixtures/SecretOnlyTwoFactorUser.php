<?php

namespace Datalogix\GuardianTwoFactor\Tests\Fixtures;

use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Testing\Fixtures\User;
use Datalogix\GuardianTwoFactor\Contracts\CanManageTwoFactorAuthentication;
use Datalogix\GuardianTwoFactor\Contracts\TwoFactorAuthenticatable;

/**
 * Manages its secret through the contracts, but cannot store recovery codes.
 */
class SecretOnlyTwoFactorUser extends User implements CanManageTwoFactorAuthentication, TwoFactorAuthenticatable
{
    protected $table = 'guardian_two_factor_trusted_devices';

    protected ?string $contractSecret = 'a-secret-value';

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
}

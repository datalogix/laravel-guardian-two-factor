<?php

namespace Datalogix\GuardianTwoFactor\Actions;

use Datalogix\Guardian\Actions\Concerns\HasRateLimiter;
use Datalogix\Guardian\Guardian;
use Datalogix\GuardianTwoFactor\Exceptions\TwoFactorPasswordConfirmationException;
use Datalogix\GuardianTwoFactor\Exceptions\TwoFactorSetupException;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TwoFactorLifecycleManager;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;

class RegenerateTwoFactorRecoveryCodes
{
    use HasRateLimiter;

    public function __construct(
        protected TwoFactorLifecycleManager $lifecycleManager,
    ) {}

    /**
     * @return list<string>
     */
    public function __invoke(object $user): array
    {
        if (! Guardian::passwordWasRecentlyConfirmed()) {
            throw TwoFactorPasswordConfirmationException::requiredForRegeneratingRecoveryCodes();
        }

        return $this->throttleAction(
            fn (): array => $this->lifecycleManager->regenerateRecoveryCodes($user),
            fn (int $seconds): never => throw TwoFactorSetupException::rateLimited($seconds),
            $this->userKey($user),
            TwoFactorPlugin::get()->getTwoFactorSetupFeature()->getMaxAttempts(),
            includeIp: false,
        );
    }
}

<?php

namespace Datalogix\GuardianTwoFactor\Actions;

use Datalogix\Guardian\Actions\Concerns\HasRateLimiter;
use Datalogix\Guardian\Guardian;
use Datalogix\GuardianTwoFactor\Exceptions\TwoFactorPasswordConfirmationException;
use Datalogix\GuardianTwoFactor\Exceptions\TwoFactorSetupException;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TwoFactorLifecycleManager;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TwoFactorSetupContext;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;

class DisableTwoFactor
{
    use HasRateLimiter;

    public function __construct(
        protected TwoFactorLifecycleManager $lifecycleManager,
    ) {}

    public function __invoke(object $user): void
    {
        if (! app(TwoFactorSetupContext::class)->canDisable($user)) {
            throw TwoFactorSetupException::requiredByFortress();
        }

        if (! Guardian::passwordWasRecentlyConfirmed()) {
            throw TwoFactorPasswordConfirmationException::requiredForDisablingTwoFactor();
        }

        $this->throttleAction(
            function () use ($user): void {
                $this->lifecycleManager->disable($user);
            },
            fn (int $seconds): never => throw TwoFactorSetupException::rateLimited($seconds),
            $this->userKey($user),
            TwoFactorPlugin::get()->getTwoFactorSetupFeature()->getMaxAttempts(),
            includeIp: false,
            clearOnSuccess: true,
        );
    }
}

<?php

namespace Datalogix\GuardianTwoFactor\Support\TwoFactor;

use Datalogix\Guardian\AbstractAuthenticationStep;
use Datalogix\Guardian\Support\Flow\LoginAttempt;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\Concerns\ReadsTheSecretOnLogin;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Support\Responsable;
use Illuminate\Database\Eloquent\Model;

class TwoFactorSetupStep extends AbstractAuthenticationStep
{
    use ReadsTheSecretOnLogin;

    /**
     * Not for a login that already proved two factors, like a passkey (the device and a fingerprint, a face or a PIN),
     * which says so with `multi_factor` in its context.
     */
    public function isRequired(LoginAttempt $login): bool
    {
        if (($login->context['multi_factor'] ?? false) === true) {
            return false;
        }

        return $this->readingTheSecret(fn (): bool => $this->plugin()->requiresTwoFactorSetup($login->user));
    }

    public function start(LoginAttempt $login): void
    {
        $this->plugin()->startPendingTwoFactorSetup($login->user, $login->remember);
    }

    public function getResponse(): string|Responsable
    {
        return $this->plugin()->getTwoFactorSetupFeature()->getResponse();
    }

    public function hasPendingState(): bool
    {
        return $this->fortress->isAuthenticated() || $this->plugin()->hasPendingTwoFactorSetup();
    }

    public function resolveUser(): ?Authenticatable
    {
        if ($this->fortress->isAuthenticated()) {
            return $this->fortress->user();
        }

        return $this->plugin()->getPendingTwoFactorSetupUser();
    }

    public function canBeCompletedBy(?Authenticatable $user): bool
    {
        return $this->fortress->isAuthenticated() || $user instanceof Model;
    }

    public function clear(): void
    {
        $this->plugin()->clearPendingTwoFactorSetup();
    }

    protected function plugin(): TwoFactorPlugin
    {
        return TwoFactorPlugin::for($this->fortress);
    }
}

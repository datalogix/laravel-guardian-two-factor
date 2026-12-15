<?php

namespace Datalogix\GuardianTwoFactor\Support\TwoFactor;

use Datalogix\Guardian\AbstractAuthenticationStep;
use Datalogix\Guardian\Support\Flow\LoginAttempt;
use Datalogix\GuardianTwoFactor\Exceptions\TwoFactorChallengeException;
use Datalogix\GuardianTwoFactor\Exceptions\TwoFactorDeliveryException;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\Concerns\ReadsTheSecretOnLogin;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Support\Responsable;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Arr;
use Illuminate\Validation\ValidationException;

class TwoFactorChallengeStep extends AbstractAuthenticationStep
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

        return $this->readingTheSecret(fn (): bool => $this->plugin()->requiresTwoFactorChallenge($login->user));
    }

    public function start(LoginAttempt $login): void
    {
        try {
            $this->plugin()->startTwoFactorChallenge($login->user, $login->remember);
        } catch (TwoFactorDeliveryException|TwoFactorChallengeException $exception) {
            // A login that fails to start leaves nothing pending, not even the challenge of an earlier one.
            $this->plugin()->clearTwoFactorChallenge();

            throw ValidationException::withMessages([
                'identifier' => Arr::flatten($exception->errors()),
            ]);
        }
    }

    public function getResponse(): string|Responsable
    {
        return $this->plugin()->getTwoFactorChallengeFeature()->getResponse();
    }

    public function hasPendingState(): bool
    {
        return $this->plugin()->hasPendingTwoFactorChallenge();
    }

    public function resolveUser(): ?Authenticatable
    {
        return $this->plugin()->getPendingTwoFactorChallengeUser();
    }

    public function canBeCompletedBy(?Authenticatable $user): bool
    {
        return $user instanceof Model;
    }

    public function clear(): void
    {
        $this->plugin()->clearTwoFactorChallenge();
    }

    protected function plugin(): TwoFactorPlugin
    {
        return TwoFactorPlugin::for($this->fortress);
    }
}

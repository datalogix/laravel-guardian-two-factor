<?php

namespace Datalogix\GuardianTwoFactor\Support\TwoFactor;

use Datalogix\Guardian\Contracts\AuthenticationStep;
use Datalogix\Guardian\Guardian;
use Datalogix\Guardian\Support\SignIn;
use Datalogix\GuardianTwoFactor\Exceptions\TwoFactorChallengeException;
use Datalogix\GuardianTwoFactor\Exceptions\TwoFactorDeliveryException;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\Concerns\ReadsTheSecretOnSignIn;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Arr;
use Illuminate\Validation\ValidationException;

class PendingTwoFactorChallengeStep implements AuthenticationStep
{
    use ReadsTheSecretOnSignIn;

    public function isRequired(SignIn $signIn): bool
    {
        return $this->readingTheSecret(fn () => TwoFactorPlugin::get()->requiresTwoFactorChallenge($signIn->user));
    }

    public function start(SignIn $signIn): void
    {
        try {
            TwoFactorPlugin::get()->startTwoFactorChallenge($signIn->user, $signIn->remember);
        } catch (TwoFactorDeliveryException $exception) {
            TwoFactorPlugin::get()->clearTwoFactorChallenge();

            throw ValidationException::withMessages([
                'login' => Arr::flatten($exception->errors()),
            ]);
        } catch (TwoFactorChallengeException $exception) {
            throw ValidationException::withMessages([
                'login' => Arr::flatten($exception->errors()),
            ]);
        }
    }

    public function response(): mixed
    {
        return TwoFactorPlugin::get()->getTwoFactorChallengeFeature()->getResponse();
    }

    public function hasPendingState(): bool
    {
        return TwoFactorPlugin::get()->hasPendingTwoFactorChallenge();
    }

    public function resolveUser(): ?Authenticatable
    {
        return TwoFactorPlugin::get()->getPendingTwoFactorChallengeUser();
    }

    public function isValid(): bool
    {
        return $this->resolveUser() instanceof Model;
    }

    public function clear(): void
    {
        TwoFactorPlugin::get()->clearTwoFactorChallenge();
    }

    public function authorize(?Authenticatable $user): void
    {
        // Blocked since the first step: passing the second must not sign them in.
        if (! $user instanceof Authenticatable || Guardian::cannotAccess($user)) {
            $this->clear();

            abort(403);
        }
    }
}

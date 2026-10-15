<?php

namespace Datalogix\GuardianTwoFactor\Support\TwoFactor;

use Datalogix\Guardian\Contracts\AuthenticationStep;
use Datalogix\Guardian\Guardian;
use Datalogix\Guardian\Support\SignIn;
use Datalogix\GuardianTwoFactor\Http\Concerns\ChecksTwoFactorSetupAccess;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\Concerns\ReadsTheSecretOnSignIn;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Eloquent\Model;

class PendingTwoFactorSetupStep implements AuthenticationStep
{
    use ChecksTwoFactorSetupAccess;
    use ReadsTheSecretOnSignIn;

    public function isRequired(SignIn $signIn): bool
    {
        return $this->readingTheSecret(fn () => TwoFactorPlugin::get()->requiresTwoFactorSetup($signIn->user));
    }

    public function start(SignIn $signIn): void
    {
        TwoFactorPlugin::get()->startPendingTwoFactorSetup($signIn->user, $signIn->remember);
    }

    public function response(): mixed
    {
        return TwoFactorPlugin::get()->getTwoFactorSetupFeature()->getResponse();
    }

    public function hasPendingState(): bool
    {
        return Guardian::isAuthenticated() || TwoFactorPlugin::get()->hasPendingTwoFactorSetup();
    }

    public function resolveUser(): ?Authenticatable
    {
        if (Guardian::isAuthenticated()) {
            return Guardian::user();
        }

        $user = TwoFactorPlugin::get()->getPendingTwoFactorSetupUser();

        return $user instanceof Authenticatable ? $user : null;
    }

    public function isValid(): bool
    {
        if (Guardian::isAuthenticated()) {
            return true;
        }

        return TwoFactorPlugin::get()->getPendingTwoFactorSetupUser() instanceof Model;
    }

    public function clear(): void
    {
        TwoFactorPlugin::get()->clearPendingTwoFactorSetup();
    }

    public function authorize(?Authenticatable $user): void
    {
        $this->abortIfCannotAccessTwoFactorSetup($user);
    }
}

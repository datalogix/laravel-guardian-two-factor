<?php

namespace Datalogix\GuardianTwoFactor\Support\TwoFactor;

use Datalogix\Guardian\Fortress;
use Datalogix\GuardianPluginKit\Support\SessionState;
use Datalogix\GuardianTwoFactor\Enums\TwoFactorMethod;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Contracts\Auth\Authenticatable;

class TwoFactorSessionManager
{
    public function __construct(
        protected SessionState $state,
    ) {}

    public function startChallenge(Fortress $fortress, Authenticatable $user, bool $remember, TwoFactorMethod $method): void
    {
        $this->state->put(TwoFactorPlugin::for($fortress)->getTwoFactorChallengeSessionKey(), [
            'user_id' => $user->getAuthIdentifier(),
            'password' => $this->passwordFingerprint($user),
            'remember' => $remember,
            'method' => $method->value,
            'started_at' => now()->timestamp,
        ]);
    }

    public function getChallenge(Fortress $fortress): ?array
    {
        return $this->state->getValid(TwoFactorPlugin::for($fortress)->getTwoFactorChallengeSessionKey(), TwoFactorPlugin::for($fortress)->getTwoFactorChallengeExpireSeconds());
    }

    public function clearChallenge(Fortress $fortress): void
    {
        $this->state->forget(TwoFactorPlugin::for($fortress)->getTwoFactorChallengeSessionKey());
    }

    public function startSetup(Fortress $fortress, string $secret, TwoFactorMethod $method, mixed $userId = null): void
    {
        $this->state->put(TwoFactorPlugin::for($fortress)->getTwoFactorSetupSessionKey(), [
            'user_id' => $userId,
            'secret' => $secret,
            'method' => $method->value,
            'started_at' => now()->timestamp,
        ]);
    }

    public function getSetup(Fortress $fortress): ?array
    {
        return $this->state->getValid(TwoFactorPlugin::for($fortress)->getTwoFactorSetupSessionKey(), TwoFactorPlugin::for($fortress)->getTwoFactorSetupExpireSeconds());
    }

    public function clearSetup(Fortress $fortress): void
    {
        $this->state->forget(TwoFactorPlugin::for($fortress)->getTwoFactorSetupSessionKey());
    }

    public function startPendingSetup(Fortress $fortress, Authenticatable $user, bool $remember, TwoFactorMethod $method): void
    {
        $this->state->put(TwoFactorPlugin::for($fortress)->getPendingTwoFactorSetupSessionKey(), [
            'user_id' => $user->getAuthIdentifier(),
            'password' => $this->passwordFingerprint($user),
            'remember' => $remember,
            'method' => $method->value,
            'started_at' => now()->timestamp,
        ]);
    }

    public function getPendingSetup(Fortress $fortress): ?array
    {
        return $this->state->getValid(TwoFactorPlugin::for($fortress)->getPendingTwoFactorSetupSessionKey(), TwoFactorPlugin::for($fortress)->getTwoFactorSetupExpireSeconds());
    }

    public function clearPendingSetup(Fortress $fortress): void
    {
        $this->state->forget(TwoFactorPlugin::for($fortress)->getPendingTwoFactorSetupSessionKey());
    }

    /**
     * Whether the user still has the password the pending step started with: a reset meanwhile
     * must also end the sign-in of whoever knew the old one.
     */
    public function hasSamePassword(?array $session, Authenticatable $user): bool
    {
        return is_string($session['password'] ?? null) && hash_equals($this->passwordFingerprint($user), $session['password']);
    }

    protected function passwordFingerprint(Authenticatable $user): string
    {
        return hash_hmac('sha256', (string) $user->getAuthPassword(), (string) config('app.key'));
    }
}

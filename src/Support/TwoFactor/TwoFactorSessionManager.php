<?php

namespace Datalogix\GuardianTwoFactor\Support\TwoFactor;

use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Support\Security\KeyedHash;
use Datalogix\Guardian\Support\Session\SessionState;
use Datalogix\GuardianTwoFactor\Enums\TwoFactorMethod;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\Concerns\UpdatesSessionState;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Contracts\Auth\Authenticatable;

class TwoFactorSessionManager
{
    use UpdatesSessionState;

    public function __construct(
        protected SessionState $state,
    ) {}

    public function startChallenge(Fortress $fortress, Authenticatable $user, bool $remember, TwoFactorMethod $method): void
    {
        $this->state->start(TwoFactorPlugin::for($fortress)->getTwoFactorChallengeSessionKey(), [
            'user_id' => $user->getAuthIdentifier(),
            'password' => KeyedHash::make((string) $user->getAuthPassword()),
            'remember' => $remember,
            'method' => $method->value,
        ]);
    }

    /**
     * @return array<string, mixed>|null
     */
    public function getChallenge(Fortress $fortress): ?array
    {
        return $this->state->getUnexpired(TwoFactorPlugin::for($fortress)->getTwoFactorChallengeSessionKey(), TwoFactorPlugin::for($fortress)->getTwoFactorChallengeExpireSeconds());
    }

    public function clearChallenge(Fortress $fortress): void
    {
        $this->state->forget(TwoFactorPlugin::for($fortress)->getTwoFactorChallengeSessionKey());
    }

    public function startSetup(Fortress $fortress, string $secret, TwoFactorMethod $method, mixed $userId = null, ?string $phone = null): void
    {
        $this->state->start(TwoFactorPlugin::for($fortress)->getTwoFactorSetupSessionKey(), [
            'user_id' => $userId,
            'secret' => $secret,
            'method' => $method->value,
            'phone' => $phone,
        ]);
    }

    /**
     * @return array<string, mixed>|null
     */
    public function getSetup(Fortress $fortress): ?array
    {
        return $this->state->getUnexpired(TwoFactorPlugin::for($fortress)->getTwoFactorSetupSessionKey(), TwoFactorPlugin::for($fortress)->getTwoFactorSetupExpireSeconds());
    }

    public function clearSetup(Fortress $fortress): void
    {
        $this->state->forget(TwoFactorPlugin::for($fortress)->getTwoFactorSetupSessionKey());
    }

    public function startPendingSetup(Fortress $fortress, Authenticatable $user, bool $remember, TwoFactorMethod $method): void
    {
        $this->state->start(TwoFactorPlugin::for($fortress)->getPendingTwoFactorSetupSessionKey(), [
            'user_id' => $user->getAuthIdentifier(),
            'password' => KeyedHash::make((string) $user->getAuthPassword()),
            'remember' => $remember,
            'method' => $method->value,
        ]);
    }

    /**
     * @return array<string, mixed>|null
     */
    public function getPendingSetup(Fortress $fortress): ?array
    {
        return $this->state->getUnexpired(TwoFactorPlugin::for($fortress)->getPendingTwoFactorSetupSessionKey(), TwoFactorPlugin::for($fortress)->getTwoFactorSetupExpireSeconds());
    }

    /**
     * The user set it up while logging in: logging in goes on once they continue.
     */
    public function finishPendingSetup(Fortress $fortress): void
    {
        $this->updateState(
            TwoFactorPlugin::for($fortress)->getPendingTwoFactorSetupSessionKey(),
            fn (array $state): array => [...$state, 'finished' => true],
            TwoFactorPlugin::for($fortress)->getTwoFactorSetupExpireSeconds(),
        );
    }

    public function clearPendingSetup(Fortress $fortress): void
    {
        $this->state->forget(TwoFactorPlugin::for($fortress)->getPendingTwoFactorSetupSessionKey());
    }

    /**
     * Whether the user still has the password the pending step started with: a reset meanwhile
     * must also end the login of whoever knew the old one.
     *
     * @param  array<string, mixed>|null  $session
     */
    public function hasSamePassword(?array $session, Authenticatable $user): bool
    {
        return is_string($session['password'] ?? null) && KeyedHash::check((string) $user->getAuthPassword(), $session['password']);
    }
}

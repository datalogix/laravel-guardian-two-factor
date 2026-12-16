<?php

namespace Datalogix\GuardianTwoFactor\Support\TwoFactor;

use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Support\Security\KeyedHash;
use Datalogix\Guardian\Support\Session\SessionState;
use Datalogix\GuardianTwoFactor\Enums\TwoFactorMethod;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\Concerns\UpdatesSessionState;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Encryption\DecryptException;
use Illuminate\Support\Facades\Crypt;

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

    /**
     * The secret is kept encrypted: the session store may not be, and the secret is all an authenticator app needs.
     */
    public function startSetup(Fortress $fortress, string $secret, TwoFactorMethod $method, mixed $userId = null, ?string $phone = null): void
    {
        $this->state->start(TwoFactorPlugin::for($fortress)->getTwoFactorSetupSessionKey(), [
            'user_id' => $userId,
            'secret' => Crypt::encryptString($secret),
            'method' => $method->value,
            'phone' => $phone,
        ]);
    }

    /**
     * @return array<string, mixed>|null
     */
    public function getSetup(Fortress $fortress): ?array
    {
        $setup = $this->state->getUnexpired(TwoFactorPlugin::for($fortress)->getTwoFactorSetupSessionKey(), TwoFactorPlugin::for($fortress)->getTwoFactorSetupExpireSeconds());

        if ($setup === null) {
            return null;
        }

        // A secret that can't be decrypted, like one kept before the key changed, ends the setup: it starts over.
        try {
            return [...$setup, 'secret' => Crypt::decryptString(is_string($setup['secret'] ?? null) ? $setup['secret'] : '')];
        } catch (DecryptException) {
            $this->clearSetup($fortress);

            return null;
        }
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

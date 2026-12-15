<?php

namespace Datalogix\GuardianTwoFactor\Support\TwoFactor;

use Datalogix\Guardian\Fortress;
use Datalogix\GuardianTwoFactor\Enums\TwoFactorMethod;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Cache\Repository;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Facades\Cache;

class TwoFactorChallengeVerifier
{
    public function __construct(
        protected TwoFactorUser $twoFactorUser,
        protected Totp $totp,
        protected DeliveredCodes $deliveredCodes,
    ) {}

    public function verify(Model $user, Fortress $fortress, string $code): TwoFactorChallengeVerificationResult
    {
        $secret = $this->twoFactorUser->getTwoFactorSecret($user, $fortress);
        $method = $this->twoFactorUser->getTwoFactorMethod($user, $fortress);

        if (is_string($secret) && $this->verifyCode($user, $fortress, $method, $secret, $code)) {
            return TwoFactorChallengeVerificationResult::totpValid();
        }

        $consumed = $this->twoFactorUser->consumeTwoFactorRecoveryCode($user, $fortress, $code);

        if ($consumed) {
            return TwoFactorChallengeVerificationResult::recoveryCodeValid();
        }

        return TwoFactorChallengeVerificationResult::invalid();
    }

    protected function verifyCode(Model $user, Fortress $fortress, TwoFactorMethod $method, string $secret, string $code): bool
    {
        if ($method->requiresDelivery()) {
            // A recovery code must not count as a wrong guess, discarding the code sent after a few.
            return $this->deliveredCodes->looksLikeCode($code)
                && $this->deliveredCodes->verify(TwoFactorPlugin::for($fortress)->getTwoFactorChallengeSessionKey(), $code, TwoFactorPlugin::for($fortress)->getTwoFactorChallengeExpireSeconds());
        }

        /** @var Model&Authenticatable $user */
        return $this->claimTotp($user, $secret, $code);
    }

    /**
     * Accepted once, one step either side of now. Keyed by the secret, not the fortress: fortresses share it.
     */
    public function claimTotp(Authenticatable $user, string $secret, string $code): bool
    {
        $cacheKey = $this->replayCacheKey($user, $secret);
        $oldTimestamp = $this->cache()->get($cacheKey);

        // Numeric, not int: Redis gives numbers back as strings.
        $result = $this->totp->verify($secret, $code, 1, is_numeric($oldTimestamp) ? (int) $oldTimestamp : null);

        // Claimed atomically: concurrent requests with the same code would read the same last step.
        if ($result === false || ! $this->cache()->add($cacheKey.':'.$result, true, now()->addSeconds(90))) {
            return false;
        }

        $this->cache()->put($cacheKey, (int) $result, now()->addSeconds(90));

        return true;
    }

    public function replayCacheKey(Authenticatable $user, string $secret): string
    {
        return implode(':', ['guardian:two-factor:totp-last-used', $user::class, $user->getAuthIdentifier(), hash('sha256', $secret)]);
    }

    protected function cache(): Repository
    {
        return Cache::store(config('guardian.cache_store'));
    }
}

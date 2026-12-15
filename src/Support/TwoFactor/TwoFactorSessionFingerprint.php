<?php

namespace Datalogix\GuardianTwoFactor\Support\TwoFactor;

use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\Guardian\Support\Security\KeyedHash;
use Datalogix\GuardianTwoFactor\Exceptions\TwoFactorSecretDecryptionException;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Facades\Session;

/**
 * The session check of the plugin: a new or changed secret logs the other sessions out, as one may belong to whoever
 * it now keeps out; turning it off keeps nobody out, so they stay.
 */
class TwoFactorSessionFingerprint
{
    public function __invoke(Model&Authenticatable $user, Fortress $fortress): bool
    {
        $key = TwoFactorPlugin::for($fortress)->getTwoFactorFingerprintSessionKey();
        $stored = Session::get($key);
        $current = $this->fingerprint($user, $fortress);

        // A session from before the fingerprint was kept: it is kept now, not taken as changed.
        if (! is_string($stored)) {
            Session::put($key, $this->hash($current));

            return true;
        }

        // A secret turned off logs nobody out.
        return $current === null || KeyedHash::check($current, $stored);
    }

    /**
     * On login, and when this session changes the secret, so only the other sessions are logged out. For every
     * fortress with the check on the guard, which shares the session: one the session never reached would otherwise
     * keep the first value it sees, maybe the changed one.
     */
    public function store(Authenticatable $user, Fortress $fortress): void
    {
        foreach (Guardian::getFortresses() as $other) {
            if ($other->getGuard() === $fortress->getGuard() && TwoFactorPlugin::enabledFor($other) && array_key_exists('two-factor', $other->getSessionChecks())) {
                Session::put(TwoFactorPlugin::for($other)->getTwoFactorFingerprintSessionKey(), $this->hash($this->fingerprint($user, $other)));
            }
        }
    }

    protected function fingerprint(Authenticatable $user, Fortress $fortress): ?string
    {
        try {
            return app(TwoFactorUser::class)->getTwoFactorSecret($user, $fortress);
        } catch (TwoFactorSecretDecryptionException) {
            // Not taken for a disabled secret: the other sessions are logged out, not kept as if it were turned off.
            return 'unreadable';
        }
    }

    /**
     * Keyed, never the secret itself: the session store may be readable. Empty for none, so a secret enabled later
     * is noticed.
     */
    protected function hash(?string $fingerprint): string
    {
        return $fingerprint === null ? '' : KeyedHash::make($fingerprint);
    }
}

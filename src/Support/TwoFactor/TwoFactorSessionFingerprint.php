<?php

namespace Datalogix\GuardianTwoFactor\Support\TwoFactor;

use Datalogix\Guardian\Fortress;
use Datalogix\GuardianTwoFactor\Exceptions\TwoFactorSecretDecryptionException;
use Illuminate\Contracts\Auth\Authenticatable;

/**
 * A new or changed secret signs the other sessions out, as one may belong to whoever it now keeps
 * out; turning it off keeps nobody out, so they stay.
 */
class TwoFactorSessionFingerprint
{
    public function __invoke(Authenticatable $user, Fortress $fortress): ?string
    {
        try {
            return app(TwoFactorUser::class)->getTwoFactorSecret($user, $fortress);
        } catch (TwoFactorSecretDecryptionException) {
            // Not taken for a disabled secret: the other sessions are signed out, not kept as if it were turned off.
            return 'unreadable';
        }
    }
}

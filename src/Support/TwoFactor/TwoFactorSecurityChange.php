<?php

namespace Datalogix\GuardianTwoFactor\Support\TwoFactor;

use Datalogix\Guardian\Guardian;
use Illuminate\Contracts\Auth\Authenticatable;

class TwoFactorSecurityChange
{
    public function apply(object $user): void
    {
        if (! $user instanceof Authenticatable) {
            return;
        }

        $fortress = Guardian::getCurrentOrDefaultFortress();

        // This session keeps the new secret, so the session check logs only the other sessions out.
        if ($fortress->isCurrentUser($user)) {
            app(TwoFactorSessionFingerprint::class)->store($user, $fortress);
        }

        // Ends every "remember me" cookie of the user but this browser's, which would log in again, and dispatches
        // RevokingAccess.
        $fortress->revokeOtherAccess($user);
    }
}

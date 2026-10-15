<?php

namespace Datalogix\GuardianTwoFactor\Support\TwoFactor;

use Datalogix\Guardian\Events\RevokingAccess;
use Datalogix\Guardian\Exceptions\UnsupportedAuthGuardException;
use Datalogix\Guardian\Guardian;
use Datalogix\Guardian\Http\Middleware\AuthenticateSession;
use Datalogix\Guardian\Support\RememberedBrowser;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Str;

class TwoFactorSecurityChange
{
    public function apply(object $user): void
    {
        if (! $user instanceof Authenticatable) {
            return;
        }

        // Ends every "remember me" cookie of the user, but this browser's.
        try {
            Guardian::authProvider()->updateRememberToken($user, Str::random(60));
            RememberedBrowser::keep($user);
        } catch (UnsupportedAuthGuardException) {
            // A guard without a provider has no remember token to rotate.
        }

        if ($user instanceof Model) {
            event(new RevokingAccess(Guardian::getCurrentOrDefaultFortress(), $user));
        }

        // The other sessions are signed out on their next request; this one stays.
        if (Guardian::auth()->id() !== null && (string) Guardian::auth()->id() === (string) $user->getAuthIdentifier()) {
            AuthenticateSession::storeFingerprints($user);
        }
    }
}

<?php

namespace Datalogix\GuardianTwoFactor\Support\TwoFactor\Concerns;

use Closure;
use Datalogix\GuardianTwoFactor\Exceptions\TwoFactorSecretDecryptionException;
use Illuminate\Validation\ValidationException;

trait ReadsTheSecretOnSignIn
{
    /**
     * A secret that can no longer be read (the key changed) is shown on the page signing in, not as an error page.
     */
    protected function readingTheSecret(Closure $callback): mixed
    {
        try {
            return $callback();
        } catch (TwoFactorSecretDecryptionException) {
            throw ValidationException::withMessages([
                'login' => [__('Your two-factor authentication could not be verified. Please contact support.')],
            ]);
        }
    }
}

<?php

namespace Datalogix\GuardianTwoFactor\Support\TwoFactor\Concerns;

use Closure;
use Datalogix\GuardianTwoFactor\Exceptions\TwoFactorSecretDecryptionException;
use Illuminate\Validation\ValidationException;

trait ReadsTheSecretOnLogin
{
    /**
     * A secret that can no longer be read (the key changed) is shown on the page logging in, not as an error page.
     */
    protected function readingTheSecret(Closure $callback): mixed
    {
        try {
            return $callback();
        } catch (TwoFactorSecretDecryptionException) {
            throw ValidationException::withMessages([
                'identifier' => [__('Your two-factor authentication could not be verified. Please contact support.')],
            ]);
        }
    }
}

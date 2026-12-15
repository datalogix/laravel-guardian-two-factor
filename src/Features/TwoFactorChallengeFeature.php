<?php

namespace Datalogix\GuardianTwoFactor\Features;

use Datalogix\Guardian\Features\Feature;
use Datalogix\Guardian\Http\Middleware\RedirectIfAuthenticated;
use Datalogix\GuardianTwoFactor\Http\Middleware\EnsureTwoFactorChallengeAccess;
use Datalogix\GuardianTwoFactor\Http\Responses\TwoFactorChallengeResponse;

class TwoFactorChallengeFeature extends Feature
{
    protected function defaultRouteSlug(): string
    {
        return 'two-factor/challenge';
    }

    protected function defaultRouteName(): string
    {
        return 'auth.two-factor.challenge';
    }

    protected function defaultResponse(): string
    {
        return TwoFactorChallengeResponse::class;
    }

    protected function defaultMaxAttempts(): int|false
    {
        return 5;
    }

    protected function page(): string
    {
        return 'two-factor-challenge';
    }

    public function registerRoutes(): void
    {
        $this->registerPageRoute($this->getRouteSlug(), [
            RedirectIfAuthenticated::class,
            EnsureTwoFactorChallengeAccess::class,
        ]);
    }
}

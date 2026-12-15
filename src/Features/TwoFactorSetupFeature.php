<?php

namespace Datalogix\GuardianTwoFactor\Features;

use Datalogix\Guardian\Features\Feature;
use Datalogix\GuardianTwoFactor\Http\Middleware\EnsureTwoFactorSetupAccess;
use Datalogix\GuardianTwoFactor\Http\Responses\TwoFactorSetupResponse;

class TwoFactorSetupFeature extends Feature
{
    protected function defaultRouteSlug(): string
    {
        return 'two-factor/setup';
    }

    protected function defaultRouteName(): string
    {
        return 'auth.two-factor.setup';
    }

    protected function defaultResponse(): string
    {
        return TwoFactorSetupResponse::class;
    }

    protected function defaultMaxAttempts(): int|false
    {
        return 5;
    }

    public function usesAuthenticatedLayout(): bool
    {
        return true;
    }

    protected function page(): string
    {
        return 'two-factor-setup';
    }

    public function registerRoutes(): void
    {
        $this->registerPageRoute($this->getRouteSlug(), EnsureTwoFactorSetupAccess::class);
    }
}

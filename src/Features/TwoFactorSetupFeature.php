<?php

namespace Datalogix\GuardianTwoFactor\Features;

use Datalogix\Guardian\Features\Feature;
use Datalogix\GuardianTwoFactor\Http\Middleware\EnsureTwoFactorSetupAccess;
use Datalogix\GuardianTwoFactor\Http\Responses\TwoFactorSetupResponse;

class TwoFactorSetupFeature extends Feature
{
    protected function defaultRouteAction()
    {
        return $this->resolveComponent('two-factor-setup');
    }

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

    public function usesSignedInLayout(): bool
    {
        return true;
    }

    protected function pageName(): string
    {
        return 'two-factor-setup';
    }

    public function registerRoutes(): void
    {
        $this->registerPageRoute($this->getRouteSlug(), EnsureTwoFactorSetupAccess::class);
    }
}

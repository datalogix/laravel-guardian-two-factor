<?php

namespace Datalogix\GuardianTwoFactor\Notifications\Concerns;

trait HasTwoFactorCodeContext
{
    protected function isSetupContext(): bool
    {
        return $this->context === 'setup';
    }
}

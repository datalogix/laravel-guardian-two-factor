<?php

namespace Datalogix\GuardianTwoFactor\Tests\Concerns;

use Datalogix\Guardian\Guardian;
use Datalogix\GuardianTwoFactor\Actions\EnableTwoFactor;
use Datalogix\GuardianTwoFactor\Actions\PrepareTwoFactorSetup;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TwoFactorSetupContext;
use PragmaRX\Google2FA\Google2FA;

/**
 * For the tests of the two-factor setup context.
 */
trait ReadsTheSetupContext
{
    protected function context(): TwoFactorSetupContext
    {
        return app(TwoFactorSetupContext::class);
    }

    protected function loginWithConfirmedPassword()
    {
        $user = $this->createUser();

        $this->actingAs($user);
        Guardian::markPasswordConfirmed();

        return $user;
    }

    protected function enableTwoFactor($user): string
    {
        $setup = app(PrepareTwoFactorSetup::class)($user);

        app(EnableTwoFactor::class)($user, ['code' => app(Google2FA::class)->getCurrentOtp($setup['secret'])]);

        return $setup['secret'];
    }
}

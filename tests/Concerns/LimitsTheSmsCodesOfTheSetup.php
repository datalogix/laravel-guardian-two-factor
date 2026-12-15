<?php

namespace Datalogix\GuardianTwoFactor\Tests\Concerns;

use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\GuardianTwoFactor\Actions\PrepareTwoFactorSetup;
use Datalogix\GuardianTwoFactor\Enums\TwoFactorMethod;
use Datalogix\GuardianTwoFactor\Exceptions\TwoFactorSetupException;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Database\Eloquent\Model;

/**
 * For the tests of the limits on the SMS codes sent while setting up two-factor: the number each one went to is
 * added to `$this->sent`, which the test sets to an empty array first.
 */
trait LimitsTheSmsCodesOfTheSetup
{
    protected function smsFortress(int|false|null $twoFactorSetupResendMaxAttempts = null): Fortress
    {
        return Fortress::make()->basic()->plugin(TwoFactorPlugin::make(
            method: 'sms',
            twoFactorSetupMaxAttempts: false,
            twoFactorSetupResendMaxAttempts: $twoFactorSetupResendMaxAttempts,
            sendSmsCodeUsing: fn ($user, string $code, string $context, $fortress, string $recipient) => $this->sent[] = $recipient,
        ));
    }

    protected function authenticatedUser(): Model
    {
        $user = $this->createUser();
        $this->actingAs($user);
        Guardian::markPasswordConfirmed();

        return $user;
    }

    protected function prepare(Model $user, string $phone): void
    {
        app(PrepareTwoFactorSetup::class)($user, TwoFactorMethod::Sms, $phone);
    }

    protected function assertRefused(callable $send): void
    {
        $sent = count($this->sent);

        try {
            $send();
            $this->fail('The code should not have been sent.');
        } catch (TwoFactorSetupException $exception) {
            $this->assertArrayHasKey('code', $exception->errors());
        }

        $this->assertCount($sent, $this->sent);
    }
}

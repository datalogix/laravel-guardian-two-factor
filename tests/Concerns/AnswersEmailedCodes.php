<?php

namespace Datalogix\GuardianTwoFactor\Tests\Concerns;

use Datalogix\Guardian\Guardian;
use Datalogix\Guardian\Support\Flow\LoginAttempt;
use Datalogix\Guardian\Support\Flow\PostAuthenticationFlow;
use Datalogix\Guardian\Support\Flow\PostAuthenticationFlowResult;
use Datalogix\GuardianTwoFactor\Actions\ConfirmTwoFactorChallenge;
use Datalogix\GuardianTwoFactor\Actions\EnableTwoFactor;
use Datalogix\GuardianTwoFactor\Actions\PrepareTwoFactorSetup;
use Datalogix\GuardianTwoFactor\Enums\TwoFactorMethod;
use Illuminate\Validation\ValidationException;

/**
 * For the tests of the codes sent by e-mail: a challenge started and answered.
 */
trait AnswersEmailedCodes
{
    protected function userWithEmailTwoFactor()
    {
        $user = $this->createUser();
        $this->actingAs($user);
        Guardian::markPasswordConfirmed();

        app(PrepareTwoFactorSetup::class)($user, TwoFactorMethod::Email);
        app(EnableTwoFactor::class)($user, ['code' => $this->lastDeliveredCode()]);

        $this->app['auth']->guard()->logout();

        return $user->fresh();
    }

    protected function inAChallenge($user): string
    {
        app(PostAuthenticationFlow::class)->handle(new LoginAttempt($user));

        return $this->lastDeliveredCode();
    }

    protected function answer(string $code): PostAuthenticationFlowResult|ValidationException
    {
        try {
            return app(ConfirmTwoFactorChallenge::class)(['code' => $code]);
        } catch (ValidationException $exception) {
            return $exception;
        }
    }
}

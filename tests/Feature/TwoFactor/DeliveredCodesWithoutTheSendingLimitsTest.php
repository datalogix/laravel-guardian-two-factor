<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\TwoFactor;

use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Support\Flow\PostAuthenticationFlowResult;
use Datalogix\GuardianTwoFactor\Actions\ConfirmTwoFactorChallenge;
use Datalogix\GuardianTwoFactor\Enums\TwoFactorMethod;
use Datalogix\GuardianTwoFactor\Tests\Concerns\AnswersEmailedCodes;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Support\Facades\Notification;

use function Orchestra\Testbench\Pest\defineEnvironment;

uses(AnswersEmailedCodes::class);

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [Fortress::make()->basic()->plugin(TwoFactorPlugin::make(method: TwoFactorMethod::Email, twoFactorChallengeResendMaxAttempts: false))]);
});

beforeEach(function () {
    Notification::fake();
});

test('successes do not count against the day', function () {
    $user = $this->userWithEmailTwoFactor();

    for ($i = 0; $i <= ConfirmTwoFactorChallenge::DAILY_MAX_ATTEMPTS; $i++) {
        expect($this->answer($this->inAChallenge($user)))->toEqual(PostAuthenticationFlowResult::authenticated());
        $this->app['auth']->guard()->logout();
        $this->travel(301)->seconds();
    }
});

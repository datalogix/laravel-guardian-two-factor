<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature;

use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Http\Responses\LoginResponse;
use Datalogix\Guardian\Support\Flow\PostAuthenticationFlowResult;
use Datalogix\GuardianTwoFactor\Http\Responses\TwoFactorChallengeResponse;
use Datalogix\GuardianTwoFactor\Http\Responses\TwoFactorSetupResponse;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;

use function Orchestra\Testbench\Pest\defineEnvironment;

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [Fortress::make()->basic()->plugin(TwoFactorPlugin::make())]);
});

test('the result of the post-authentication flow resolves the correct response for each result', function () {
    expect(PostAuthenticationFlowResult::authenticated()->toResponse(LoginResponse::class))->toBeInstanceOf(LoginResponse::class);
    expect(PostAuthenticationFlowResult::pending('two-factor-challenge')->toResponse(LoginResponse::class))->toBeInstanceOf(TwoFactorChallengeResponse::class);
    expect(PostAuthenticationFlowResult::pending('two-factor-setup')->toResponse(LoginResponse::class))->toBeInstanceOf(TwoFactorSetupResponse::class);
});

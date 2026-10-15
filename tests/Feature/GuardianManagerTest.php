<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature;

use Datalogix\Guardian\Http\Responses\LoginResponse;
use Datalogix\Guardian\Support\AuthenticationFlowResult;
use Datalogix\GuardianTwoFactor\Http\Responses\TwoFactorChallengeResponse;
use Datalogix\GuardianTwoFactor\Http\Responses\TwoFactorSetupResponse;
use Datalogix\GuardianTwoFactor\Tests\TestCase;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;

class GuardianManagerTest extends TestCase
{
    public function test_respond_to_auth_flow_resolves_the_correct_response_for_each_result(): void
    {
        $manager = app('guardian');

        // basic() alone does not configure two-factor.
        $manager->plugin(TwoFactorPlugin::make());

        $this->assertInstanceOf(LoginResponse::class, $manager->respondToAuthenticationFlow(AuthenticationFlowResult::authenticated(), LoginResponse::class));
        $this->assertInstanceOf(TwoFactorChallengeResponse::class, $manager->respondToAuthenticationFlow(AuthenticationFlowResult::pending('two-factor-challenge'), LoginResponse::class));
        $this->assertInstanceOf(TwoFactorSetupResponse::class, $manager->respondToAuthenticationFlow(AuthenticationFlowResult::pending('two-factor-setup'), LoginResponse::class));
    }
}

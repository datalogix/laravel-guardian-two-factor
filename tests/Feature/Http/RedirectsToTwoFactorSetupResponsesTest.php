<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\Http;

use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Http\Responses\LoginResponse;
use Datalogix\Guardian\Http\Responses\SignUpResponse;
use Datalogix\GuardianTwoFactor\Http\Responses\TwoFactorChallengeResponse;
use Datalogix\GuardianTwoFactor\Http\Responses\TwoFactorSetupResponse;
use Datalogix\GuardianTwoFactor\Tests\TestCase;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Http\Request;

class RedirectsToTwoFactorSetupResponsesTest extends TestCase
{
    protected function fortresses(): array
    {
        return [Fortress::make()->basic()->emailVerification(isRequired: false)->plugin(TwoFactorPlugin::make(requireSetupOnLogin: true))];
    }

    public function test_login_response_redirects_to_two_factor_setup_when_required(): void
    {
        $user = $this->createUser();
        $this->actingAs($user);

        $response = (new LoginResponse)->toResponse(Request::create('/'));

        $this->assertSame(TwoFactorPlugin::get()->getTwoFactorSetupFeature()->getUrl(), $response->getTargetUrl());
    }

    public function test_sign_up_response_redirects_to_two_factor_setup_when_required(): void
    {
        $user = $this->createUser();
        $this->actingAs($user);

        $response = (new SignUpResponse)->toResponse(Request::create('/'));

        $this->assertSame(TwoFactorPlugin::get()->getTwoFactorSetupFeature()->getUrl(), $response->getTargetUrl());
    }

    public function test_two_factor_challenge_response_redirects_to_the_challenge_page(): void
    {
        $response = (new TwoFactorChallengeResponse)->toResponse(Request::create('/'));

        $this->assertSame(TwoFactorPlugin::get()->getTwoFactorChallengeFeature()->getUrl(), $response->getTargetUrl());
    }

    public function test_two_factor_setup_response_redirects_to_the_setup_page(): void
    {
        $response = (new TwoFactorSetupResponse)->toResponse(Request::create('/'));

        $this->assertSame(TwoFactorPlugin::get()->getTwoFactorSetupFeature()->getUrl(), $response->getTargetUrl());
    }

    public function test_login_response_redirects_to_setup_for_an_unauthenticated_pending_setup(): void
    {
        $user = $this->createUser();
        TwoFactorPlugin::get()->startPendingTwoFactorSetup($user, remember: true);

        $response = (new LoginResponse)->toResponse(Request::create('/'));

        $this->assertSame(TwoFactorPlugin::get()->getTwoFactorSetupFeature()->getUrl(), $response->getTargetUrl());
    }

    public function test_login_response_does_not_redirect_to_setup_for_a_guest_without_a_pending_setup(): void
    {
        $response = (new LoginResponse)->toResponse(Request::create('/'));

        $this->assertNotSame(TwoFactorPlugin::get()->getTwoFactorSetupFeature()->getUrl(), $response->getTargetUrl());
    }
}

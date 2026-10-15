<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature;

use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\Guardian\Http\Responses\LoginResponse;
use Datalogix\Guardian\Http\Responses\SignUpResponse;
use Datalogix\Guardian\Response\Redirector;
use Datalogix\GuardianTwoFactor\Http\Middleware\RedirectIfTwoFactorSetupRequired;
use Datalogix\GuardianTwoFactor\Tests\TestCase;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Http\Request;

class SignedInRequirementsTest extends TestCase
{
    protected function fortresses(): array
    {
        return [
            Fortress::make()->basic()->emailVerification(isRequired: false)->plugin(TwoFactorPlugin::make(requireSetupOnLogin: true))
                ->authenticatedRouteMiddleware(['ping']),
        ];
    }

    public function test_its_requirement_comes_before_the_core_ones(): void
    {
        $this->assertSame(
            ['two-factor-setup', 'email-verification'],
            array_keys(Guardian::getDefaultFortress()->getSignedInRequirements()),
        );
    }

    public function test_a_requirement_placed_first_sends_the_user_to_its_page(): void
    {
        $this->actingAs($this->createUser());
        Guardian::getDefaultFortress()->signedInRequirement(
            'accept-terms',
            fn (?Authenticatable $user, Fortress $fortress) => $user !== null && $fortress->getId() === 'default',
            fn () => Redirector::redirect('/terms'),
            before: 'two-factor-setup',
        );

        $this->assertSame(url('/terms'), (new LoginResponse)->toResponse(Request::create('/'))->getTargetUrl());
        $this->assertSame(url('/terms'), (new SignUpResponse)->toResponse(Request::create('/'))->getTargetUrl());
    }

    public function test_a_requirement_met_lets_the_next_one_redirect(): void
    {
        $this->actingAs($this->createUser());
        Guardian::getDefaultFortress()->signedInRequirement('accept-terms', fn () => false, fn () => Redirector::redirect('/terms'), after: 'two-factor-setup');

        $this->assertSame(TwoFactorPlugin::get()->twoFactorSetupUrl(), (new LoginResponse)->toResponse(Request::create('/'))->getTargetUrl());
    }

    public function test_its_requirement_is_removed(): void
    {
        $this->actingAs($this->createUser());
        Guardian::getDefaultFortress()->withoutSignedInRequirement('two-factor-setup');

        $this->assertNull(Guardian::getUnmetSignedInRequirement(Guardian::user()));
    }

    public function test_the_two_factor_setup_middleware_runs_before_those_added(): void
    {
        $middleware = Guardian::getDefaultFortress()->getAuthenticatedRouteMiddleware();

        $this->assertSame([RedirectIfTwoFactorSetupRequired::class, 'ping'], array_slice($middleware, -2));
    }
}

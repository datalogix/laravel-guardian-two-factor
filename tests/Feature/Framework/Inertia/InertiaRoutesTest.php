<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\Framework\Inertia;

use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Framework\Inertia\InertiaAdapter;
use Datalogix\GuardianTwoFactor\Framework\Inertia\Controllers\TwoFactorChallengeController;
use Datalogix\GuardianTwoFactor\Framework\Inertia\Controllers\TwoFactorSetupController;
use Datalogix\GuardianTwoFactor\Tests\TestCase;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Support\Facades\Route;
use PHPUnit\Framework\Attributes\Group;

#[Group('inertia')]
class InertiaRoutesTest extends TestCase
{
    protected function fortresses(): array
    {
        return [
            Fortress::make()->inertia()->basic()->plugin(TwoFactorPlugin::make()),
        ];
    }

    public function test_pages_get_their_submit_endpoint(): void
    {
        $submit = Route::getRoutes()->getByName('auth.two-factor.challenge.submit');

        $this->assertNotNull($submit, 'auth.two-factor.challenge.submit is not registered');
        $this->assertSame(['POST'], $submit->methods());
        $this->assertSame(TwoFactorChallengeController::class.'@submit', $submit->getActionName());
    }

    public function test_two_factor_setup_registers_all_of_its_endpoints(): void
    {
        foreach (array_keys(TwoFactorSetupController::endpoints()) as $endpoint) {
            $this->assertNotNull(
                Route::getRoutes()->getByName("auth.two-factor.setup.{$endpoint}"),
                "auth.two-factor.setup.{$endpoint} is not registered"
            );
        }

        $destroy = Route::getRoutes()->getByName('auth.two-factor.setup.trusted-devices.destroy');

        $this->assertSame(['device' => '[0-9]+'], $destroy->wheres);
        $this->assertSame(['DELETE'], $destroy->methods());
    }

    public function test_endpoints_keep_the_page_middleware(): void
    {
        $page = Route::getRoutes()->getByName('auth.two-factor.setup');
        $prepare = Route::getRoutes()->getByName('auth.two-factor.setup.prepare');

        $this->assertSame($page->middleware(), $prepare->middleware());
    }

    public function test_page_components_are_named_after_the_prefix_and_the_page(): void
    {
        $default = Fortress::make()->inertia();

        $this->assertSame('Guardian/TwoFactorSetup', InertiaAdapter::component('two-factor-setup', $default));
        $this->assertSame('Guardian/TwoFactorChallenge', InertiaAdapter::component('two-factor-challenge', $default));
    }
}

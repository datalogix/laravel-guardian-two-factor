<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature;

use Datalogix\Guardian\Fortress;
use Datalogix\GuardianPluginKit\Testing\Fixtures\Steps\AcceptTermsStep;
use Datalogix\GuardianTwoFactor\Tests\TestCase;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;

class AuthenticationStepsTest extends TestCase
{
    public function test_the_steps_of_the_core_and_of_the_plugins_come_in_order(): void
    {
        $this->assertSame(
            ['two-factor-challenge', 'two-factor-setup'],
            array_keys(Fortress::make()->id('app')->plugin(TwoFactorPlugin::make())->getAuthenticationSteps()),
        );
    }

    public function test_a_step_is_placed_before_or_after_another(): void
    {
        $fortress = Fortress::make()->id('app')->plugin(TwoFactorPlugin::make())
            ->authenticationStep('terms', AcceptTermsStep::class, before: 'two-factor-challenge')
            ->authenticationStep('welcome', AcceptTermsStep::class, after: 'two-factor-setup');

        $this->assertSame(
            ['terms', 'two-factor-challenge', 'two-factor-setup', 'welcome'],
            array_keys($fortress->getAuthenticationSteps()),
        );
    }

    public function test_a_step_of_the_same_name_is_replaced_where_it_is(): void
    {
        $fortress = Fortress::make()->id('app')->plugin(TwoFactorPlugin::make())->authenticationStep('two-factor-challenge', AcceptTermsStep::class);

        $this->assertSame(['two-factor-challenge', 'two-factor-setup'], array_keys($fortress->getAuthenticationSteps()));
        $this->assertInstanceOf(AcceptTermsStep::class, $fortress->getAuthenticationStep('two-factor-challenge'));
    }

    public function test_a_step_is_moved_when_placed_again(): void
    {
        $fortress = Fortress::make()->id('app')->authenticationStep('terms', AcceptTermsStep::class)
            ->plugin(TwoFactorPlugin::make())
            ->authenticationStep('terms', AcceptTermsStep::class, after: 'two-factor-setup');

        $this->assertSame(['two-factor-challenge', 'two-factor-setup', 'terms'], array_keys($fortress->getAuthenticationSteps()));
    }

    public function test_a_step_is_removed(): void
    {
        $fortress = Fortress::make()->id('app')->plugin(TwoFactorPlugin::make())->withoutAuthenticationStep('two-factor-setup');

        $this->assertFalse($fortress->hasAuthenticationStep('two-factor-setup'));
        $this->assertTrue($fortress->hasAuthenticationStep('two-factor-challenge'));
    }
}

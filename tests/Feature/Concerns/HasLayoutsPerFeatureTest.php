<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\Concerns;

use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Framework\Livewire\Layout;
use Datalogix\GuardianTwoFactor\Tests\TestCase;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;

class HasLayoutsPerFeatureTest extends TestCase
{
    public function test_two_factor_challenge_and_setup_layouts_are_scoped_independently(): void
    {
        $fortress = Fortress::make()->basic()->plugin(TwoFactorPlugin::make(
            challengeLayout: Layout::Split,
            setupLayout: Layout::Simple,
        ));

        $this->assertSame(Layout::Split->value, $fortress->getLayoutForPage('two-factor-challenge'));
        $this->assertSame(Layout::Simple->value, $fortress->getLayoutForPage('two-factor-setup'));
    }
}

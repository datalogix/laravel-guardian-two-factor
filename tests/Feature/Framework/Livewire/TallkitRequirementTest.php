<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\Framework\Livewire;

use Datalogix\Guardian\Exceptions\FrameworkConfigurationException;
use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Framework\Livewire\LivewireAdapter;
use Datalogix\GuardianTwoFactor\Tests\TestCase;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use PHPUnit\Framework\Attributes\Group;

#[Group('livewire')]
class TallkitRequirementTest extends TestCase
{
    protected function useTheBundledViews(): void
    {
        $this->app['view']->replaceNamespace('guardian', dirname(__DIR__, 4).'/vendor/datalogix/laravel-guardian/src/Framework/Livewire/resources/views');
        // The finder keeps the views it already found, with the test ones.
        $this->app['view']->getFinder()->flush();
    }

    protected function validate(Fortress $fortress): void
    {
        app(LivewireAdapter::class)->validateFortress($fortress);
    }

    public function test_an_account_layout_leaves_the_bundled_one_for_the_pages_shown_signed_out(): void
    {
        $this->useTheBundledViews();

        $this->expectException(FrameworkConfigurationException::class);

        $layout = 'guardian-tests::guardian.layouts.simple';

        $this->validate(
            Fortress::make()->id('default')->livewire(views: 'guardian-tests::guardian')->plugin(TwoFactorPlugin::make())
                ->signedInLayout($layout)
                ->layoutForPage('two-factor-challenge', $layout)
        );
    }
}

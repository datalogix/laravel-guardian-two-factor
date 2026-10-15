<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\Auth;

use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\GuardianTwoFactor\Tests\TestCase;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;

class SignedInPageTest extends TestCase
{
    protected function fortresses(): array
    {
        return [Fortress::make()->basic()->passwordUpdate()->plugin(TwoFactorPlugin::make())];
    }

    public function test_the_page_is_listed_among_the_core_ones_in_order(): void
    {
        $pages = Guardian::getSignedInPages();

        $this->assertSame(['update-password', 'two-factor-setup'], array_column($pages, 'page'));
        $this->assertSame(TwoFactorPlugin::get()->twoFactorSetupUrl(), $pages[1]['url']);
        $this->assertSame([false, false], array_column($pages, 'danger'));
    }

    public function test_the_page_gets_the_signed_in_layout_once_signed_in(): void
    {
        $fortress = Guardian::getDefaultFortress()->signedInLayout('layouts.app');

        $this->assertTrue($fortress->usesSignedInLayout('two-factor-setup'));
        $this->assertSame('layouts.app', $fortress->getLayoutForPage('two-factor-setup'));
        $this->assertNotSame('layouts.app', $fortress->getLayoutForPage('two-factor-setup', signedIn: false));
    }
}

<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature;

use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Framework\Livewire\Layout;
use Datalogix\GuardianTwoFactor\Enums\TwoFactorMethod;
use Datalogix\GuardianTwoFactor\Tests\TestCase;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;

class FortressTest extends TestCase
{
    public function test_the_account_pages_get_the_account_layout_once_signed_in(): void
    {
        $fortress = Fortress::make()->plugin(TwoFactorPlugin::make())->layout(Layout::Split)->signedInLayout('layouts.app');

        $this->assertSame('layouts.app', $fortress->getLayoutForPage('two-factor-setup'));
        $this->assertSame(Layout::Split->value, $fortress->getLayoutForPage('two-factor-setup', signedIn: false));
        $this->assertSame(Layout::Split->value, $fortress->getLayoutForPage('login'));

        $fortress->layoutForPage('two-factor-setup', Layout::Simple);

        $this->assertSame(Layout::Simple->value, $fortress->getLayoutForPage('two-factor-setup'));
    }

    public function test_a_preset_keeps_what_was_configured_before_it(): void
    {
        $fortress = Fortress::make()->id('shop')->default()->login(routeSlug: 'sign-in')->plugin(TwoFactorPlugin::make(method: 'email'))->product();

        $this->assertTrue($fortress->isDefault());
        $this->assertSame('/sign-in', $fortress->getLoginFeature()->getRouteSlug());
        $this->assertSame(TwoFactorMethod::Email, TwoFactorPlugin::for($fortress)->getTwoFactorMethod());
    }
}

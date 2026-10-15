<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\Actions\Concerns;

use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\GuardianTwoFactor\Tests\TestCase;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;

class HasRateLimiterTest extends TestCase
{
    public function test_the_two_factor_plugin_scopes_its_throttle_keys_to_its_fortress(): void
    {
        // Two-factor challenges are throttled by the fortress of the plugin, whichever is current.
        $key = function (Fortress $fortress) {
            $plugin = TwoFactorPlugin::for($fortress->plugin(TwoFactorPlugin::make()));

            return (new \ReflectionMethod($plugin, 'throttleKey'))->invoke($plugin, 'someone');
        };

        Guardian::setCurrentFortress(Fortress::make()->basic('other'));

        $this->assertSame($key(Fortress::make()->basic('one')), $key(Fortress::make()->basic('one')));
        $this->assertNotSame($key(Fortress::make()->basic('one')), $key(Fortress::make()->basic('two')));
    }
}

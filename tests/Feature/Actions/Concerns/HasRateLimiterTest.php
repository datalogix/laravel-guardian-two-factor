<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\Actions\Concerns;

use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;

test('the two-factor plugin scopes its throttle keys to its fortress', function () {
    // Two-factor challenges are throttled by the fortress of the plugin, whichever is current.
    $key = function (Fortress $fortress) {
        $plugin = TwoFactorPlugin::for($fortress->plugin(TwoFactorPlugin::make()));

        return (new \ReflectionMethod($plugin, 'throttleKey'))->invoke($plugin, 'someone');
    };

    Guardian::setCurrentFortress(Fortress::make()->basic('other'));

    expect($key(Fortress::make()->basic('one')))->toBe($key(Fortress::make()->basic('one')));
    expect($key(Fortress::make()->basic('two')))->not->toBe($key(Fortress::make()->basic('one')));
});

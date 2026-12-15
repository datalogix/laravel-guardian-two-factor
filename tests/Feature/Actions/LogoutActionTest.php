<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\Actions;

use Datalogix\Guardian\Actions\Logout;
use Datalogix\Guardian\Guardian;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;

it('ends the pending two-factor steps of every fortress', function () {
    Guardian::getDefaultFortress()->plugin(TwoFactorPlugin::make());
    $user = $this->createUser();
    TwoFactorPlugin::get()->startTwoFactorSetup('JBSWY3DPEHPK3PXP', user: $user);
    TwoFactorPlugin::get()->startPendingTwoFactorSetup($user);
    $this->actingAs($user);

    app(Logout::class)();

    expect(TwoFactorPlugin::get()->getTwoFactorSetupSession())->toBeNull();
    expect(TwoFactorPlugin::get()->hasPendingTwoFactorSetup())->toBeFalse();
    expect(TwoFactorPlugin::get()->hasPendingTwoFactorChallenge())->toBeFalse();
});

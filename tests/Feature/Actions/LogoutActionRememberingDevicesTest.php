<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\Actions;

use Datalogix\Guardian\Actions\Logout;
use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TwoFactorUser;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;

use function Orchestra\Testbench\Pest\defineEnvironment;

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [Fortress::make()->basic()->plugin(TwoFactorPlugin::make(rememberOnDevice: true))]);
});

it('keeps the trusted device for the next login', function () {
    $user = $this->createUser();
    app(TwoFactorUser::class)->saveTwoFactorSecret($user, Guardian::getCurrentOrDefaultFortress(), 'JBSWY3DPEHPK3PXP');
    TwoFactorPlugin::get()->rememberTwoFactorOnCurrentDevice($user->fresh());
    $cookie = app('cookie')->queued('guardian_default_remember_2fa');
    app('cookie')->flushQueuedCookies();

    $this->actingAs($user);
    app(Logout::class)();

    // "Remember this device" is for the next logins, so logging out keeps it.
    expect(app('cookie')->queued('guardian_default_remember_2fa'))->toBeNull();

    $this->app['request']->cookies->set($cookie->getName(), $cookie->getValue());

    expect(TwoFactorPlugin::get()->requiresTwoFactorChallenge($user->fresh()))->toBeFalse();
});

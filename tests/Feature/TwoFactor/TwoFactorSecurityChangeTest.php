<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\TwoFactor;

use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\Guardian\Testing\Fixtures\BareGuard;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TwoFactorSecurityChange;
use Illuminate\Support\Facades\Auth;
use stdClass;

it('ends the remember me cookies of the user', function () {
    $user = $this->createUser(['remember_token' => 'the-old-token']);

    app(TwoFactorSecurityChange::class)->apply($user);

    expect($user->fresh()->getRememberToken())->not->toBe('the-old-token');
});

test('something that is not a user is left alone', function () {
    $this->expectNotToPerformAssertions();

    app(TwoFactorSecurityChange::class)->apply(new stdClass);
});

test('a guard without users of its own to remember is left alone', function () {
    Auth::extend('bare', fn () => new BareGuard);
    config(['auth.guards.bare' => ['driver' => 'bare']]);
    Guardian::setCurrentFortress(Fortress::make()->basic('bare')->guard('bare'));
    $user = $this->createUser(['remember_token' => 'the-old-token']);

    app(TwoFactorSecurityChange::class)->apply($user);

    expect($user->fresh()->getRememberToken())->toBe('the-old-token');
});

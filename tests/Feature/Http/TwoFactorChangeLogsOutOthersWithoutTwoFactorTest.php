<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\Http;

use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\GuardianTwoFactor\Tests\Concerns\SwitchesBrowsers;

use function Orchestra\Testbench\Pest\defineEnvironment;

uses(SwitchesBrowsers::class);

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [Fortress::make()->basic()]);
});

test('nothing is kept in the session of a fortress without two-factor', function () {
    $this->asTheOwner($this->user());

    $this->visitAProtectedPage()->assertOk();

    expect(session()->has('guardian.'.Guardian::getDefaultFortress()->getId().'.two-factor.fingerprint'))->toBeFalse();
});

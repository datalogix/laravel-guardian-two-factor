<?php

namespace Datalogix\GuardianTwoFactor\Tests\Unit\Support\TwoFactor;

use Datalogix\GuardianTwoFactor\Support\TwoFactor\RecoveryCodes;

test('generate returns requested total', function () {
    $codes = (new RecoveryCodes)->generate(8);

    expect($codes)->toHaveCount(8);
});

test('generate default total is eight', function () {
    expect((new RecoveryCodes)->generate())->toHaveCount(8);
});

test('generated codes are unique hex strings', function () {
    $codes = (new RecoveryCodes)->generate(20);

    expect(array_unique($codes))->toHaveCount(20);

    foreach ($codes as $code) {
        expect($code)->toMatch('/^[0-9a-f]{24}$/');
    }
});

<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\Exceptions;

use Datalogix\Guardian\Exceptions\PasswordConfirmationException;
use Datalogix\GuardianTwoFactor\Exceptions\TwoFactorPasswordConfirmationException;

test('static factories carry a password error', function (string $factory, string $message) {
    $exception = TwoFactorPasswordConfirmationException::{$factory}();

    expect($exception)->toBeInstanceOf(PasswordConfirmationException::class);
    expect($exception->errors()['password'])->toBe([$message]);
})->with([
    'requiredForEnablingTwoFactor' => ['requiredForEnablingTwoFactor', 'Please confirm your password before enabling two-factor authentication.'],
    'requiredForDisablingTwoFactor' => ['requiredForDisablingTwoFactor', 'Please confirm your password before disabling two-factor authentication.'],
    'requiredForRegeneratingRecoveryCodes' => ['requiredForRegeneratingRecoveryCodes', 'Please confirm your password before regenerating two-factor recovery codes.'],
]);

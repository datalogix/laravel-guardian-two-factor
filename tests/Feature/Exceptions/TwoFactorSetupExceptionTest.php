<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\Exceptions;

use Datalogix\GuardianTwoFactor\Exceptions\TwoFactorSetupException;
use Illuminate\Validation\ValidationException;

test('static factories carry a generic code error', function (string $factory) {
    $exception = TwoFactorSetupException::{$factory}();

    expect($exception)->toBeInstanceOf(ValidationException::class);
    expect($exception->errors()['code'])->toBe([__('auth.failed')]);
})->with([
    'invalidCode' => ['invalidCode'],
    'missingPendingSecret' => ['missingPendingSecret'],
]);

test('invalid account label', function () {
    expect(TwoFactorSetupException::invalidAccountLabel()->errors()['code'])->toBe(['Could not determine a valid account label for two-factor setup.']);
});

test('rate limited', function () {
    $exception = TwoFactorSetupException::rateLimited(5);

    expect($exception->errors()['code'])->toBe(['Too many attempts. Please try again in 5 seconds.']);
});

test('unable to store secret does not blame the user', function () {
    expect(TwoFactorSetupException::unableToStoreSecret()->errors()['code'])->toBe(['We could not save your two-factor settings. Please try again later.']);
});

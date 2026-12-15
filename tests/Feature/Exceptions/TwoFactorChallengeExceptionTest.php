<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\Exceptions;

use Datalogix\GuardianTwoFactor\Exceptions\TwoFactorChallengeException;
use Illuminate\Validation\ValidationException;

test('invalid', function () {
    $exception = TwoFactorChallengeException::invalid();

    expect($exception)->toBeInstanceOf(ValidationException::class);
    expect($exception->errors()['code'])->toBe([__('auth.failed')]);
});

test('not pending', function () {
    expect(TwoFactorChallengeException::notPending()->errors()['code'])->toBe([__('auth.failed')]);
});

test('rate limited', function () {
    $exception = TwoFactorChallengeException::rateLimited(10);

    expect($exception->errors()['code'])->toBe([__('auth.throttle', ['seconds' => 10, 'minutes' => 1])]);
});

<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\Exceptions;

use Datalogix\GuardianTwoFactor\Enums\TwoFactorMethod;
use Datalogix\GuardianTwoFactor\Exceptions\TwoFactorDeliveryException;
use Illuminate\Validation\ValidationException;

test('unavailable method for SMS tells the user without the details', function () {
    $exception = TwoFactorDeliveryException::unavailableMethod(TwoFactorMethod::Sms);

    expect($exception)->toBeInstanceOf(ValidationException::class);
    expect($exception->errors()['code'][0])->toBe("We can't send codes by SMS right now. Please contact support.");
});

test('unavailable method for email mentions the method', function () {
    $exception = TwoFactorDeliveryException::unavailableMethod(TwoFactorMethod::Email);

    expect($exception->errors()['code'])->toBe([__('Two-factor delivery is not configured for method: :method', ['method' => 'email'])]);
});

test('missing recipient', function () {
    $exception = TwoFactorDeliveryException::missingRecipient(TwoFactorMethod::Sms);

    expect($exception->errors()['code'])->toBe([__('Could not determine a recipient for two-factor method: :method', ['method' => 'sms'])]);
});

<?php

namespace Datalogix\GuardianTwoFactor\Tests\Unit\Enums;

use Datalogix\GuardianTwoFactor\Enums\TwoFactorMethod;

test('TOTP does not require delivery', function () {
    expect(TwoFactorMethod::Totp->requiresDelivery())->toBeFalse();
});

test('email requires delivery', function () {
    expect(TwoFactorMethod::Email->requiresDelivery())->toBeTrue();
});

test('SMS requires delivery', function () {
    expect(TwoFactorMethod::Sms->requiresDelivery())->toBeTrue();
});

test('cases have expected values', function () {
    expect(TwoFactorMethod::Totp->value)->toBe('totp');
    expect(TwoFactorMethod::Email->value)->toBe('email');
    expect(TwoFactorMethod::Sms->value)->toBe('sms');
});

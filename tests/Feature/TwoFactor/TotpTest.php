<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\TwoFactor;

use Datalogix\GuardianTwoFactor\Support\TwoFactor\Totp;
use PragmaRX\Google2FA\Google2FA;

beforeEach(function () {
    $this->totp = new Totp;
});

test('generate secret has requested length', function () {
    $secret = $this->totp->generateSecret(32);

    expect($secret)->not->toBeEmpty();
    expect($this->totp->generateSecret(32))->not->toBe($secret);
});

test('make otpauth URI contains issuer and account', function () {
    $secret = $this->totp->generateSecret();

    $uri = $this->totp->makeOtpAuthUri($secret, 'user@example.com', 'Guardian');

    expect($uri)->toStartWith('otpauth://totp/');
    expect($uri)->toContain('Guardian');
    expect($uri)->toContain('user%40example.com');
});

test('make otpauth URI defaults issuer to app name', function () {
    $secret = $this->totp->generateSecret();

    $uri = $this->totp->makeOtpAuthUri($secret, 'user@example.com');

    expect($uri)->toContain(rawurlencode(config('app.name')));
});

test('verify accepts the current valid code', function () {
    $secret = $this->totp->generateSecret();
    $code = app(Google2FA::class)->getCurrentOtp($secret);

    expect($this->totp->verify($secret, $code))->not->toBeFalse();
});

test('verify rejects an invalid code', function () {
    $secret = $this->totp->generateSecret();

    expect($this->totp->verify($secret, '000000'))->toBeFalse();
});

test('verify rejects malformed codes', function () {
    $secret = $this->totp->generateSecret();

    expect($this->totp->verify($secret, 'abcdef'))->toBeFalse();
    expect($this->totp->verify($secret, '12345'))->toBeFalse();
    expect($this->totp->verify($secret, ''))->toBeFalse();
});

test('verify strips whitespace', function () {
    $secret = $this->totp->generateSecret();
    $code = app(Google2FA::class)->getCurrentOtp($secret);

    expect($this->totp->verify($secret, ' '.$code.' '))->not->toBeFalse();
});

test('resolve account label prefers email over identifier', function () {
    $user = $this->createUser(['email' => 'label@example.com']);

    expect($this->totp->resolveAccountLabel($user))->toBe('label@example.com');
});

test('resolve account label falls back to default', function () {
    expect($this->totp->resolveAccountLabel(new \stdClass, 'user'))->toBe('user');
});

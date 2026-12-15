<?php

namespace Datalogix\GuardianTwoFactor\Tests\Unit\Support\TwoFactor;

use Datalogix\GuardianTwoFactor\Support\TwoFactor\QrCode;

test('svg generates valid svg markup', function () {
    $svg = (new QrCode)->svg('otpauth://totp/Guardian:user@example.com?secret=ABCDEF&issuer=Guardian');

    expect($svg)->toContain('<svg');
    expect($svg)->toContain('</svg>');
});

test('svg respects the requested size', function () {
    $svg = (new QrCode)->svg('content', 300);

    expect($svg)->toContain('width="300');
    expect($svg)->toContain('height="300');
});

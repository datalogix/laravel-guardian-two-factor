<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\TwoFactor;

use Datalogix\GuardianTwoFactor\Support\TwoFactor\TrustedDevices;
use Datalogix\GuardianTwoFactor\Tests\Concerns\ReadsTheCurrentFortress;
use Illuminate\Support\Facades\Schema;

uses(ReadsTheCurrentFortress::class);

beforeEach(function () {
    // An app that never enabled trusted devices: the migration never ran.
    Schema::dropIfExists('guardian_two_factor_trusted_devices');

    $this->trustedDevices = new TrustedDevices;
});

test('is available is false without the table', function () {
    expect($this->trustedDevices->isAvailable())->toBeFalse();
});

test('issue returns null', function () {
    expect($this->trustedDevices->issue($this->fortress(), $this->createUser(), 30))->toBeNull();
});

test('touch if valid returns false', function () {
    expect($this->trustedDevices->touchIfValid($this->fortress(), $this->createUser(), 1, 'token'))->toBeFalse();
});

test('list returns an empty array', function () {
    expect($this->trustedDevices->list($this->fortress(), $this->createUser()))->toBe([]);
});

test('revoke returns false', function () {
    expect($this->trustedDevices->revoke(1, $this->fortress(), $this->createUser()))->toBeFalse();
});

test('revoke all returns zero', function () {
    expect($this->trustedDevices->revokeAll($this->fortress(), $this->createUser()))->toBe(0);
});

test('prune returns zero', function () {
    expect($this->trustedDevices->prune())->toBe(0);
});

test('revoke everywhere returns zero', function () {
    expect($this->trustedDevices->revokeEverywhere($this->createUser()))->toBe(0);
});

test('list everywhere returns an empty array', function () {
    expect($this->trustedDevices->listEverywhere($this->createUser()))->toBe([]);
});

<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\TwoFactor;

use Datalogix\GuardianTwoFactor\Support\TwoFactor\TwoFactorUser;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

test('a column added after the worker started is found by the next request', function () {
    $user = $this->createUser();
    $hasColumn = fn (TwoFactorUser $twoFactorUser) => (fn () => $this->hasColumn($user, 'added_later'))->call($twoFactorUser);

    expect($hasColumn(new TwoFactorUser))->toBeFalse();

    Schema::table('users', fn (Blueprint $table) => $table->string('added_later')->nullable());

    expect($hasColumn(new TwoFactorUser))->toBeTrue();
});

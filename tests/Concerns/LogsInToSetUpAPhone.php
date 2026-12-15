<?php

namespace Datalogix\GuardianTwoFactor\Tests\Concerns;

use Datalogix\Guardian\Guardian;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Facades\Hash;

/**
 * For the tests of the phone numbers of two-factor by SMS.
 */
trait LogsInToSetUpAPhone
{
    protected function authenticatedUser(array $attributes = []): Model
    {
        $user = $this->createUser(['password' => Hash::make('secret123'), ...$attributes]);
        $this->actingAs($user);
        Guardian::markPasswordConfirmed();

        return $user;
    }
}

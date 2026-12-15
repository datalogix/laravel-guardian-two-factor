<?php

namespace Datalogix\GuardianTwoFactor\Tests\Concerns;

use Datalogix\Guardian\Guardian;
use Illuminate\Support\Facades\Hash;

/**
 * For the tests of the two-factor setup through Inertia.
 */
trait LogsInForTheInertiaSetup
{
    protected function loginUser(bool $confirmedPassword = true)
    {
        $user = $this->createUser(['password' => Hash::make('secret123')]);

        $this->actingAs($user);

        if ($confirmedPassword) {
            Guardian::markPasswordConfirmed();
        }

        return $user;
    }
}

<?php

namespace Datalogix\GuardianTwoFactor\Tests\Concerns;

use Datalogix\Guardian\Guardian;
use Illuminate\Support\Facades\Hash;

/**
 * For the tests of the Livewire two-factor setup page.
 */
trait LogsInForTheLivewireSetup
{
    protected function authenticatedUserWithConfirmedPassword()
    {
        $user = $this->createUser(['password' => Hash::make('secret123')]);
        $this->actingAs($user);
        Guardian::markPasswordConfirmed();

        return $user;
    }
}

<?php

namespace Datalogix\GuardianTwoFactor\Tests\Concerns;

use Datalogix\Guardian\Guardian;

/**
 * For the tests of what the Livewire two-factor setup page shows when mounted.
 */
trait LogsInToMountTheSetup
{
    protected function loginUser()
    {
        $user = $this->createUser();
        $this->actingAs($user);
        Guardian::markPasswordConfirmed();

        return $user;
    }
}

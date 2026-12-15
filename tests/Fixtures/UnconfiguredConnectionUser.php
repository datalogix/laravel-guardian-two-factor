<?php

namespace Datalogix\GuardianTwoFactor\Tests\Fixtures;

use Datalogix\Guardian\Testing\Fixtures\User;

/**
 * Points at an unconfigured connection, so schema inspection throws.
 */
class UnconfiguredConnectionUser extends User
{
    protected $connection = 'not-a-configured-connection';
}

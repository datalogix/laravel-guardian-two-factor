<?php

namespace Datalogix\GuardianTwoFactor\Tests\Concerns;

use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;

/**
 * The fortress of the current request, or the default one.
 */
trait ReadsTheCurrentFortress
{
    protected function fortress(): Fortress
    {
        return Guardian::getCurrentOrDefaultFortress();
    }
}

<?php

namespace Datalogix\GuardianTwoFactor\Events;

use Datalogix\Guardian\Fortress;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Foundation\Events\Dispatchable;

class AllTwoFactorTrustedDevicesRevoked
{
    use Dispatchable;

    public function __construct(
        public readonly Fortress $fortress,
        public readonly Model $user,
        public readonly int $count = 0,
    ) {}
}

<?php

namespace Datalogix\GuardianTwoFactor\Support\Prunables;

use Datalogix\Guardian\Contracts\Prunable;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TrustedDevices;

class TrustedDevicesPrunable implements Prunable
{
    public function prune(array $fortresses, ?int $days = null): int
    {
        return app(TrustedDevices::class)->prune($days ?? (int) (config('guardian-two-factor.prune.trusted_devices_days') ?? 30));
    }

    public function describeCount(int $count): string
    {
        return "{$count} trusted device(s)";
    }
}

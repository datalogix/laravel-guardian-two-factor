<?php

namespace Datalogix\GuardianTwoFactor\Support\TwoFactor;

use Datalogix\GuardianPluginKit\Events\CollectingUserData;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use DateTimeInterface;

/**
 * Adds the two-factor settings and the trusted devices to the data a user exports, without the secrets.
 */
class TwoFactorDataExport
{
    public function handle(CollectingUserData $event): void
    {
        if (TwoFactorPlugin::enabledFor($event->fortress)) {
            $event->add('two_factor', $this->twoFactor($event));
        }

        // From every fortress, like the sessions: another one may have two-factor on.
        $event->add('trusted_devices', app(TrustedDevices::class)->listEverywhere($event->user));
    }

    protected function twoFactor(CollectingUserData $event): array
    {
        $twoFactorUser = app(TwoFactorUser::class);

        if (! $twoFactorUser->hasTwoFactorEnabled($event->user, $event->fortress)) {
            return ['enabled' => false];
        }

        $enabledAt = $twoFactorUser->getTwoFactorConfirmedAt($event->user);

        return [
            'enabled' => true,
            'method' => $twoFactorUser->getTwoFactorMethod($event->user, $event->fortress)->value,
            'enabled_at' => $enabledAt instanceof DateTimeInterface ? $enabledAt->format(DATE_ATOM) : $enabledAt,
            'recovery_codes_left' => $twoFactorUser->getTwoFactorRecoveryCodesCount($event->user, $event->fortress),
        ];
    }
}

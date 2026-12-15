<?php

namespace Datalogix\GuardianTwoFactor\Support\TwoFactor;

use Datalogix\Guardian\Events\CollectingUserData;
use Datalogix\GuardianTwoFactor\Exceptions\TwoFactorSecretDecryptionException;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use DateTimeInterface;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Eloquent\Model;

/**
 * Adds the two-factor settings and the trusted devices to the data a user exports, without the secrets.
 */
class TwoFactorDataExport
{
    public function handle(CollectingUserData $event): void
    {
        /** @var Model&Authenticatable $user */
        $user = $event->user;

        $event->addSection('two-factor', [
            ...TwoFactorPlugin::enabledFor($event->fortress) ? $this->twoFactor($event) : [],
            // From every fortress, like the sessions: another one may have two-factor on.
            'trusted_devices' => app(TrustedDevices::class)->listEverywhere($user),
        ]);
    }

    /**
     * @return array<string, mixed>
     */
    protected function twoFactor(CollectingUserData $event): array
    {
        $twoFactorUser = app(TwoFactorUser::class);

        try {
            if (! $twoFactorUser->hasTwoFactorEnabled($event->user, $event->fortress)) {
                return ['enabled' => false];
            }

            $method = $twoFactorUser->getTwoFactorMethod($event->user, $event->fortress)->value;
        } catch (TwoFactorSecretDecryptionException) {
            // The method is kept with the secret: the rest is still exported.
            $method = null;
        }

        $enabledAt = $twoFactorUser->getTwoFactorConfirmedAt($event->user);

        return [
            'enabled' => true,
            'method' => $method,
            'enabled_at' => $enabledAt instanceof DateTimeInterface ? $enabledAt->format(DATE_ATOM) : $enabledAt,
            'recovery_codes_left' => $twoFactorUser->getTwoFactorRecoveryCodesCount($event->user, $event->fortress),
            ...array_filter(['phone' => $twoFactorUser->getTwoFactorPhone($event->user)]),
        ];
    }
}

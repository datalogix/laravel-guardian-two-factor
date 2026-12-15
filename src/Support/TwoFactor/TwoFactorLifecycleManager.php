<?php

namespace Datalogix\GuardianTwoFactor\Support\TwoFactor;

use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\GuardianTwoFactor\Enums\TwoFactorAccountEvent;
use Datalogix\GuardianTwoFactor\Events\TwoFactorDisabled;
use Datalogix\GuardianTwoFactor\Events\TwoFactorRecoveryCodesRegenerated;
use Datalogix\GuardianTwoFactor\Exceptions\TwoFactorSecretDecryptionException;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Database\Eloquent\Model;

class TwoFactorLifecycleManager
{
    public function __construct(
        protected TwoFactorUser $twoFactorUser,
        protected RecoveryCodes $recoveryCodes,
    ) {}

    public function disable(object $user): void
    {
        $fortress = Guardian::getCurrentOrDefaultFortress();

        $wasEnabled = $this->isEnabled($user, $fortress);

        $this->twoFactorUser->saveTwoFactorSecret($user, $fortress, null);
        $this->twoFactorUser->saveTwoFactorRecoveryCodes($user, $fortress, []);
        $this->twoFactorUser->saveTwoFactorPhone($user, null);

        // Nothing to tell, or to revoke, for a user who never had it on.
        if ($wasEnabled && $user instanceof Model) {
            TwoFactorPlugin::get()->revokeTrustedTwoFactorDevicesEverywhere($user);
            event(new TwoFactorDisabled($fortress, $user));
            $fortress->recordAccountEvent($user, TwoFactorAccountEvent::TwoFactorDisabled);
        }

        TwoFactorPlugin::get()->clearTwoFactorSetup();
        TwoFactorPlugin::get()->clearTwoFactorChallenge();
        TwoFactorPlugin::get()->forgetRememberedTwoFactorDevice();
    }

    /**
     * @return list<string>
     */
    public function regenerateRecoveryCodes(object $user): array
    {
        if (! $this->twoFactorUser->canStoreTwoFactorRecoveryCodes($user)) {
            return [];
        }

        $fortress = Guardian::getCurrentOrDefaultFortress();

        // They stand in for codes of a two-factor the user has on: none to stand in for otherwise.
        if (! $this->isEnabled($user, $fortress)) {
            return [];
        }

        $codes = $this->recoveryCodes->generate();

        $this->twoFactorUser->saveTwoFactorRecoveryCodes($user, $fortress, $codes);

        if ($user instanceof Model) {
            event(new TwoFactorRecoveryCodesRegenerated($fortress, $user, count($codes)));
            $fortress->recordAccountEvent($user, TwoFactorAccountEvent::TwoFactorRecoveryCodesRegenerated);
        }

        return $codes;
    }

    /**
     * An unreadable secret is still there: disabling it is how it is set up again.
     */
    protected function isEnabled(object $user, Fortress $fortress): bool
    {
        try {
            return $this->twoFactorUser->hasTwoFactorEnabled($user, $fortress);
        } catch (TwoFactorSecretDecryptionException) {
            return true;
        }
    }
}

<?php

namespace Datalogix\GuardianTwoFactor\Support\TwoFactor;

use Datalogix\Guardian\Guardian;
use Datalogix\GuardianTwoFactor\Enums\TwoFactorAccountEvent;
use Datalogix\GuardianTwoFactor\Enums\TwoFactorMethod;
use Datalogix\GuardianTwoFactor\Events\TwoFactorEnabled;
use Datalogix\GuardianTwoFactor\Exceptions\TwoFactorSecretDecryptionException;
use Datalogix\GuardianTwoFactor\Exceptions\TwoFactorSetupException;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Eloquent\Model;

class TwoFactorSetupManager
{
    public function __construct(
        protected TwoFactorUser $twoFactorUser,
        protected RecoveryCodes $recoveryCodes,
        protected Totp $totp,
        protected DeliveredCodes $deliveredCodes,
        protected TwoFactorChallengeVerifier $verifier,
    ) {}

    public function enableFromPendingSetup(object $user, string $code): array
    {
        $session = TwoFactorPlugin::get()->getTwoFactorSetupSession($user instanceof Authenticatable ? $user : null);
        $pendingSecret = $session['secret'] ?? null;
        $method = TwoFactorMethod::tryFrom((string) ($session['method'] ?? '')) ?? TwoFactorPlugin::get()->getTwoFactorMethod();

        if (! is_string($pendingSecret) || blank($pendingSecret)) {
            throw TwoFactorSetupException::missingPendingSecret();
        }

        $fortress = Guardian::getCurrentOrDefaultFortress();

        try {
            $replacesSecret = $this->twoFactorUser->hasTwoFactorEnabled($user, $fortress);
        } catch (TwoFactorSecretDecryptionException) {
            // Unreadable, but there: replaced like a readable one.
            $replacesSecret = true;
        }

        // A pending sign-in proved only the first factor: it must not replace a secret the owner enabled meanwhile.
        if (! Guardian::isAuthenticated() && $replacesSecret) {
            TwoFactorPlugin::get()->clearTwoFactorSetup();

            throw TwoFactorSetupException::alreadyEnabled();
        }

        $valid = match (true) {
            $method->requiresDelivery() => $this->deliveredCodes->verify(TwoFactorPlugin::for($fortress)->getTwoFactorSetupSessionKey(), $code, TwoFactorPlugin::for($fortress)->getTwoFactorSetupExpireSeconds()),
            $user instanceof Authenticatable => $this->verifier->claimTotp($user, $pendingSecret, $code),
            default => $this->totp->verify($pendingSecret, $code, 1) !== false,
        };

        if (! $valid) {
            throw TwoFactorSetupException::invalidCode();
        }

        $storedSecret = $method->value.':'.$pendingSecret;

        if (! $this->twoFactorUser->canStoreTwoFactorSecret($user) || ! $this->twoFactorUser->saveTwoFactorSecret($user, $fortress, $storedSecret)) {
            TwoFactorPlugin::get()->clearTwoFactorSetup();

            throw TwoFactorSetupException::unableToStoreSecret();
        }

        $recoveryCodes = [];

        if ($this->twoFactorUser->canStoreTwoFactorRecoveryCodes($user)) {
            $recoveryCodes = $this->recoveryCodes->generate();
            $this->twoFactorUser->saveTwoFactorRecoveryCodes($user, $fortress, $recoveryCodes);
        }

        TwoFactorPlugin::get()->clearTwoFactorSetup();

        app(TwoFactorSecurityChange::class)->apply($user);

        // A device trusted to skip the old secret must not skip the new one.
        if ($replacesSecret && $user instanceof Model) {
            TwoFactorPlugin::get()->revokeTrustedTwoFactorDevicesEverywhere($user);
        }

        if (TwoFactorPlugin::get()->hasPendingTwoFactorSetup()) {
            TwoFactorPlugin::get()->completePendingTwoFactorSetupLogin();
        }

        if ($user instanceof Model) {
            event(new TwoFactorEnabled($fortress, $user));
            $fortress->recordAccountEvent($user, TwoFactorAccountEvent::TwoFactorEnabled);
        }

        return $recoveryCodes;
    }
}

<?php

namespace Datalogix\GuardianTwoFactor\Support\TwoFactor;

use Datalogix\Guardian\Fortress;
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

    /**
     * @return list<string>
     */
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

        // A pending login proved only the first factor: it must not replace a secret the owner enabled meanwhile.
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

        $phone = $method === TwoFactorMethod::Sms && is_string($session['phone'] ?? null) ? $session['phone'] : null;

        // Before anything is saved: the confirmed number would be lost, and codes sent to another one.
        if ($phone !== null && ! $this->twoFactorUser->canStoreTwoFactorPhone($user)) {
            TwoFactorPlugin::get()->clearTwoFactorSetup();

            throw TwoFactorSetupException::unableToStorePhone();
        }

        if ($phone !== null && $replacesSecret && $this->isEnabledBySms($user, $fortress)) {
            return $this->changePhone($user, $phone);
        }

        $storedSecret = $method->value.':'.$pendingSecret;

        if (! $this->twoFactorUser->canStoreTwoFactorSecret($user) || ! $this->twoFactorUser->saveTwoFactorSecret($user, $fortress, $storedSecret)) {
            TwoFactorPlugin::get()->clearTwoFactorSetup();

            throw TwoFactorSetupException::unableToStoreSecret();
        }

        // Confirmed by the code it got: the one the challenge sends to from now on.
        if ($phone !== null) {
            $this->twoFactorUser->saveTwoFactorPhone($user, $phone);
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

        // Logging in goes on once the user continues, after keeping the recovery codes.
        if (TwoFactorPlugin::get()->hasPendingTwoFactorSetup()) {
            TwoFactorPlugin::get()->finishPendingTwoFactorSetup();
        }

        if ($user instanceof Model) {
            event(new TwoFactorEnabled($fortress, $user));
            $fortress->recordAccountEvent($user, TwoFactorAccountEvent::TwoFactorEnabled);
        }

        return $recoveryCodes;
    }

    protected function isEnabledBySms(object $user, Fortress $fortress): bool
    {
        try {
            return $this->twoFactorUser->hasTwoFactorEnabled($user, $fortress)
                && $this->twoFactorUser->getTwoFactorMethod($user, $fortress) === TwoFactorMethod::Sms;
        } catch (TwoFactorSecretDecryptionException) {
            return false;
        }
    }

    /**
     * Only where the codes go changes: the secret, the recovery codes and the trusted devices stay, as the
     * second factor is still the same.
     *
     * @return array<int, string>
     */
    protected function changePhone(object $user, string $phone): array
    {
        $previous = $this->twoFactorUser->getTwoFactorPhone($user);

        $this->twoFactorUser->saveTwoFactorPhone($user, $phone);

        TwoFactorPlugin::get()->clearTwoFactorSetup();

        if ($previous !== $phone && $user instanceof Model) {
            Guardian::getCurrentOrDefaultFortress()->recordAccountEvent($user, TwoFactorAccountEvent::TwoFactorPhoneChanged, array_filter([
                'from' => PhoneNumber::mask($previous),
                'to' => PhoneNumber::mask($phone),
            ]));
        }

        return [];
    }
}

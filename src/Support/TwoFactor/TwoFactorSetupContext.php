<?php

namespace Datalogix\GuardianTwoFactor\Support\TwoFactor;

use Datalogix\Guardian\Exceptions\PasswordConfirmationException;
use Datalogix\Guardian\Guardian;
use Datalogix\Guardian\Support\Database\UserAttributes;
use Datalogix\GuardianTwoFactor\Enums\TwoFactorMethod;
use Datalogix\GuardianTwoFactor\Exceptions\TwoFactorSecretDecryptionException;
use Datalogix\GuardianTwoFactor\Http\Concerns\ChecksTwoFactorSetupAccess;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Eloquent\Model;

class TwoFactorSetupContext
{
    use ChecksTwoFactorSetupAccess;

    public function __construct(
        protected TwoFactorUser $twoFactorUser,
        protected Totp $totp,
        protected QrCode $qrCode,
    ) {}

    public function user(): ?object
    {
        $user = Guardian::user();

        if (is_object($user)) {
            return $user;
        }

        $pendingUser = TwoFactorPlugin::get()->getPendingTwoFactorSetupUser();

        return is_object($pendingUser) ? $pendingUser : null;
    }

    public function abortIfCannotAccess(mixed $user): void
    {
        $this->abortIfCannotAccessTwoFactorSetup($user);
    }

    public function authorizedUser(bool $requireAuthenticated = false): ?object
    {
        $user = $requireAuthenticated ? Guardian::user() : $this->user();

        if (! $user || ($requireAuthenticated && ! $user instanceof Model)) {
            return null;
        }

        $this->abortIfCannotAccessTwoFactorSetup($user);

        return $user;
    }

    public function method(): TwoFactorMethod
    {
        if (TwoFactorPlugin::get()->hasPendingTwoFactorSetup()) {
            return TwoFactorPlugin::get()->getPendingTwoFactorSetupMethod();
        }

        $user = $this->user();

        // Only the setup of this user: another one may have left its own in this browser.
        return TwoFactorPlugin::get()->getTwoFactorSetupMethod($user instanceof Authenticatable ? $user : null);
    }

    /**
     * @return array{
     *     enabled: bool,
     *     secretUnreadable: bool,
     *     canDisable: bool,
     *     canManageRecoveryCodes: bool,
     *     recoveryCodesCount: int,
     *     trustedDevices: array<int, array<string, mixed>>,
     * }
     */
    public function summary(?object $user): array
    {
        $fortress = Guardian::getCurrentOrDefaultFortress();

        $summary = [
            'enabled' => false,
            'secretUnreadable' => false,
            'canDisable' => false,
            'canManageRecoveryCodes' => false,
            'recoveryCodesCount' => 0,
            'trustedDevices' => [],
        ];

        try {
            $enabled = $this->twoFactorUser->hasTwoFactorEnabled($user, $fortress);
        } catch (TwoFactorSecretDecryptionException) {
            return [...$summary, 'enabled' => true, 'secretUnreadable' => true, 'canDisable' => true];
        }

        if (! $enabled) {
            return $summary;
        }

        $summary['enabled'] = true;
        $summary['canDisable'] = $this->canDisable($user);
        $summary['canManageRecoveryCodes'] = $this->twoFactorUser->canStoreTwoFactorRecoveryCodes($user);

        if ($summary['canManageRecoveryCodes']) {
            $summary['recoveryCodesCount'] = $this->twoFactorUser->getTwoFactorRecoveryCodesCount($user, $fortress);
        }

        $summary['trustedDevices'] = $this->trustedDevices();

        return $summary;
    }

    public function canDisable(object $user): bool
    {
        if (! $user instanceof Authenticatable) {
            return true;
        }

        try {
            $this->twoFactorUser->hasTwoFactorEnabled($user, Guardian::getCurrentOrDefaultFortress());
        } catch (TwoFactorSecretDecryptionException) {
            return true;
        }

        return ! TwoFactorPlugin::get()->isTwoFactorRequiredFor($user);
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    public function trustedDevices(): array
    {
        $user = Guardian::user();

        return $user instanceof Model ? TwoFactorPlugin::get()->listTrustedTwoFactorDevices($user) : [];
    }

    /**
     * @return array{method: TwoFactorMethod, secret: string, uri: ?string, qrSvg: ?string}|null
     */
    public function pendingSetup(?object $user): ?array
    {
        $session = TwoFactorPlugin::get()->getTwoFactorSetupSession($user instanceof Authenticatable ? $user : null);
        $secret = $session['secret'] ?? null;

        if (! is_object($user) || ! is_string($secret) || blank($secret)) {
            return null;
        }

        $method = TwoFactorMethod::tryFrom((string) ($session['method'] ?? '')) ?? TwoFactorPlugin::get()->getTwoFactorMethod();

        if ($method !== TwoFactorMethod::Totp) {
            return ['method' => $method, 'secret' => $secret, 'uri' => null, 'qrSvg' => null];
        }

        $uri = $this->totp->makeOtpAuthUri($secret, $this->totp->resolveAccountLabel($user));

        return ['method' => $method, 'secret' => $secret, 'uri' => $uri, 'qrSvg' => $this->qrCode->svg($uri)];
    }

    /**
     * The number SMS codes go to, masked, while two-factor by SMS is on: to change it, a new setup confirms another.
     */
    public function maskedPhone(?object $user): ?string
    {
        if (! TwoFactorPlugin::get()->asksForTwoFactorPhone()) {
            return null;
        }

        try {
            $enabledBySms = $this->twoFactorUser->hasTwoFactorEnabled($user, Guardian::getCurrentOrDefaultFortress())
                && $this->twoFactorUser->getTwoFactorMethod($user, Guardian::getCurrentOrDefaultFortress()) === TwoFactorMethod::Sms;
        } catch (TwoFactorSecretDecryptionException) {
            return null;
        }

        return $enabledBySms ? PhoneNumber::mask($this->twoFactorUser->getTwoFactorPhone($user)) : null;
    }

    /**
     * What the field of the number starts with: the confirmed one, or one the application keeps.
     */
    public function phoneToFill(?object $user): string
    {
        $phone = $this->twoFactorUser->getTwoFactorPhone($user);

        foreach (['phone_number', 'phone'] as $attribute) {
            $value = $user instanceof Model ? UserAttributes::get($user, $attribute) : null;
            $phone ??= is_string($value) && filled($value) ? $value : null;
        }

        return (string) $phone;
    }

    public function redirectToPasswordConfirmation(PasswordConfirmationException $exception): mixed
    {
        return Guardian::redirectToPasswordConfirmation($exception, TwoFactorPlugin::get()->getTwoFactorSetupUrl() ?? throw $exception);
    }
}

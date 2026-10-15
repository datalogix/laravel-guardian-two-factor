<?php

namespace Datalogix\GuardianTwoFactor\Actions;

use Datalogix\Guardian\Actions\Concerns\HasRateLimiter;
use Datalogix\Guardian\Guardian;
use Datalogix\GuardianTwoFactor\Enums\TwoFactorMethod;
use Datalogix\GuardianTwoFactor\Exceptions\TwoFactorPasswordConfirmationException;
use Datalogix\GuardianTwoFactor\Exceptions\TwoFactorSetupException;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\DeliveredCodes;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\QrCode;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\Totp;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TwoFactorUser;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Eloquent\Model;

class PrepareTwoFactorSetup
{
    use HasRateLimiter;

    public function __invoke(object $user, ?TwoFactorMethod $method = null): array
    {
        if (Guardian::isAuthenticated() && ! Guardian::passwordWasRecentlyConfirmed()) {
            throw TwoFactorPasswordConfirmationException::requiredForEnablingTwoFactor();
        }

        // A pending sign-in proved only the first factor: it must not replace a secret the owner enabled meanwhile.
        if (! Guardian::isAuthenticated() && app(TwoFactorUser::class)->hasTwoFactorEnabled($user, Guardian::getCurrentOrDefaultFortress())) {
            TwoFactorPlugin::get()->clearTwoFactorSetup();

            throw TwoFactorSetupException::alreadyEnabled();
        }

        return $this->throttleAction(
            function () use ($user, $method) {
                $method ??= TwoFactorPlugin::get()->getTwoFactorMethod();
                $totp = app(Totp::class);
                $forApp = ! $method->requiresDelivery();
                $sendsCode = $user instanceof Model && ! $forApp;
                $account = $forApp ? $totp->resolveAccountLabel($user) : null;

                // Before anything changes: the setup in progress and its sends stay as they were.
                if ($forApp && blank($account)) {
                    throw TwoFactorSetupException::invalidAccountLabel();
                }

                // Before the setup is replaced: a refused one keeps the code already sent.
                if ($sendsCode) {
                    $this->reserveSetupCodeDelivery($user);
                }

                $secret = $totp->generateSecret();

                TwoFactorPlugin::get()->startTwoFactorSetup($secret, $method, $user instanceof Authenticatable ? $user : null);

                $uri = $forApp ? $totp->makeOtpAuthUri($secret, $account) : null;

                if ($sendsCode) {
                    $this->sendSetupCode($user, $method);
                }

                return [
                    'secret' => $secret,
                    'uri' => $uri,
                    'qr_svg' => $uri !== null ? app(QrCode::class)->svg($uri) : null,
                    'method' => $method->value,
                ];
            },
            fn (int $seconds) => throw TwoFactorSetupException::rateLimited($seconds),
            $this->userKey($user),
            TwoFactorPlugin::get()->getTwoFactorSetupFeature()->getMaxAttempts(),
            includeIp: false,
        );
    }

    /**
     * Limited like the codes of the challenge: each one is an e-mail or SMS sent.
     */
    protected function reserveSetupCodeDelivery(Model $user): void
    {
        $fortress = Guardian::getCurrentOrDefaultFortress();

        $this->reserveAttempt(
            $this->throttleKey('2fa-setup-delivery|'.$user->getAuthIdentifier(), includeIp: false),
            TwoFactorPlugin::for($fortress)->getTwoFactorSetupResendMaxAttempts(),
            fn (int $seconds) => throw TwoFactorSetupException::rateLimited($seconds),
            TwoFactorPlugin::for($fortress)->getTwoFactorSetupResendDecaySeconds() ?: null,
        );
    }

    protected function sendSetupCode(Model $user, TwoFactorMethod $method): void
    {
        $fortress = Guardian::getCurrentOrDefaultFortress();

        $code = app(DeliveredCodes::class)->issue(TwoFactorPlugin::for($fortress)->getTwoFactorSetupSessionKey(), TwoFactorPlugin::for($fortress)->getTwoFactorSetupExpireSeconds());

        if ($code !== null) {
            TwoFactorPlugin::get()->dispatchTwoFactorCode($user, $method, $code, 'setup');
        }
    }
}

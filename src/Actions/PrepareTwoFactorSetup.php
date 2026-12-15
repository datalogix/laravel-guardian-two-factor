<?php

namespace Datalogix\GuardianTwoFactor\Actions;

use Datalogix\Guardian\Actions\Concerns\HasRateLimiter;
use Datalogix\Guardian\Guardian;
use Datalogix\GuardianTwoFactor\Enums\TwoFactorMethod;
use Datalogix\GuardianTwoFactor\Exceptions\TwoFactorPasswordConfirmationException;
use Datalogix\GuardianTwoFactor\Exceptions\TwoFactorSetupException;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\DeliveredCodes;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\PhoneNumber;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\QrCode;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\Totp;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TwoFactorUser;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Eloquent\Model;
use Throwable;

class PrepareTwoFactorSetup
{
    use HasRateLimiter;

    /**
     * `$phone` is the number an SMS setup sends its code to, typed on the page: without it, the one the user has.
     *
     * @return array{secret: string, uri: ?string, qr_svg: ?string, method: string}
     */
    public function __invoke(object $user, ?TwoFactorMethod $method = null, ?string $phone = null): array
    {
        // Logging in asks for the code of an Eloquent user only: another one would turn it on and never get in again.
        if (! $user instanceof Model) {
            throw TwoFactorSetupException::unsupportedUser();
        }

        if (Guardian::isAuthenticated() && ! Guardian::passwordWasRecentlyConfirmed()) {
            throw TwoFactorPasswordConfirmationException::requiredForEnablingTwoFactor();
        }

        // A pending login proved only the first factor: it must not replace a secret the owner enabled meanwhile.
        if (! Guardian::isAuthenticated() && app(TwoFactorUser::class)->hasTwoFactorEnabled($user, Guardian::getCurrentOrDefaultFortress())) {
            TwoFactorPlugin::get()->clearTwoFactorSetup();

            throw TwoFactorSetupException::alreadyEnabled();
        }

        $method ??= TwoFactorPlugin::get()->getTwoFactorMethod();
        $phone = $this->phone($user, $method, $phone);

        return $this->throttleAction(
            function () use ($user, $method, $phone): array {
                $totp = app(Totp::class);
                $forApp = ! $method->requiresDelivery();
                $sendsCode = ! $forApp;
                $account = $forApp ? $totp->resolveAccountLabel($user) : null;

                // Before anything changes: the setup in progress and its sends stay as they were.
                if ($forApp && blank($account)) {
                    throw TwoFactorSetupException::invalidAccountLabel();
                }

                // Before the setup is replaced: a refused one keeps the code already sent.
                if ($sendsCode) {
                    /** @var Model&Authenticatable $user */
                    $this->reserveSetupCodeDelivery($user, $phone);
                }

                $secret = $totp->generateSecret();

                TwoFactorPlugin::get()->startTwoFactorSetup($secret, $method, $user instanceof Authenticatable ? $user : null, $phone);

                $uri = $forApp ? $totp->makeOtpAuthUri($secret, $account) : null;

                if ($sendsCode) {
                    /** @var Model&Authenticatable $user */
                    $this->sendSetupCode($user, $method, $phone);
                }

                return [
                    'secret' => $secret,
                    'uri' => $uri,
                    'qr_svg' => $uri !== null ? app(QrCode::class)->svg($uri) : null,
                    'method' => $method->value,
                ];
            },
            fn (int $seconds): never => throw TwoFactorSetupException::rateLimited($seconds),
            $this->userKey($user),
            TwoFactorPlugin::get()->getTwoFactorSetupFeature()->getMaxAttempts(),
            includeIp: false,
        );
    }

    /**
     * Limited like the codes of the challenge: each one is an e-mail or SMS sent. The number is typed on the
     * page, so it is limited too, and so is the address: otherwise many accounts could send to any number.
     *
     * @param  Model&Authenticatable  $user
     */
    protected function reserveSetupCodeDelivery(Model $user, ?string $phone): void
    {
        $plugin = TwoFactorPlugin::for(Guardian::getCurrentOrDefaultFortress());
        $maxAttempts = $plugin->getTwoFactorSetupResendMaxAttempts();
        $decaySeconds = $plugin->getTwoFactorSetupResendDecaySeconds();
        $dailyMaxAttempts = $this->shouldThrottle($maxAttempts) ? TwoFactorPlugin::DAILY_DELIVERIES : false;
        $onLockout = fn (int $seconds): never => throw TwoFactorSetupException::rateLimited($seconds);
        $key = '2fa-setup-delivery|'.$user->getAuthIdentifier();

        $this->reserveAttempt($this->throttleKey($key, includeIp: false), $maxAttempts, $onLockout, $decaySeconds);
        $this->reserveAttempt($this->throttleKey('daily|'.$key, includeIp: false), $dailyMaxAttempts, $onLockout, 86400);
        $this->reserveAttempt($this->throttleKey('2fa-setup-delivery'), $this->ipMaxAttempts($maxAttempts), $onLockout, $decaySeconds);

        if ($phone !== null) {
            $phoneKey = '2fa-setup-delivery-phone|'.$phone;

            $this->reserveAttempt($this->throttleKey($phoneKey, includeIp: false), $maxAttempts, $onLockout, $decaySeconds);
            $this->reserveAttempt($this->throttleKey('daily|'.$phoneKey, includeIp: false), $dailyMaxAttempts, $onLockout, 86400);
        }
    }

    /**
     * Before anything is sent: a number that is not one, or one that could not be kept once confirmed, is
     * refused under its field.
     */
    protected function phone(object $user, TwoFactorMethod $method, ?string $typed): ?string
    {
        if ($method !== TwoFactorMethod::Sms || ! TwoFactorPlugin::get()->asksForTwoFactorPhone()) {
            return null;
        }

        if (! app(TwoFactorUser::class)->canStoreTwoFactorPhone($user)) {
            throw TwoFactorSetupException::unableToStorePhone();
        }

        $phone = PhoneNumber::normalize(
            $typed ?? app(TwoFactorUser::class)->getTwoFactorPhone($user),
            TwoFactorPlugin::get()->getTwoFactorPhoneCountryCode(),
        );

        return $phone ?? throw TwoFactorSetupException::invalidPhone();
    }

    /**
     * @param  Model&Authenticatable  $user
     */
    protected function sendSetupCode(Model $user, TwoFactorMethod $method, ?string $phone): void
    {
        $fortress = Guardian::getCurrentOrDefaultFortress();

        $code = app(DeliveredCodes::class)->issue(TwoFactorPlugin::for($fortress)->getTwoFactorSetupSessionKey(), TwoFactorPlugin::for($fortress)->getTwoFactorSetupExpireSeconds());

        try {
            if ($code !== null) {
                TwoFactorPlugin::get()->dispatchTwoFactorCode($user, $method, $code, 'setup', $phone);
            }
        } catch (Throwable $exception) {
            // Nothing was sent: the page must not wait for its code.
            TwoFactorPlugin::get()->clearTwoFactorSetup();

            throw $exception;
        }
    }
}

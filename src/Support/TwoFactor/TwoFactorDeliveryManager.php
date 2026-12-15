<?php

namespace Datalogix\GuardianTwoFactor\Support\TwoFactor;

use Closure;
use Datalogix\Guardian\Fortress;
use Datalogix\GuardianTwoFactor\Enums\TwoFactorMethod;
use Datalogix\GuardianTwoFactor\Exceptions\TwoFactorConfigurationException;
use Datalogix\GuardianTwoFactor\Exceptions\TwoFactorDeliveryException;
use Datalogix\GuardianTwoFactor\Notifications\TwoFactorCodeNotification;
use Datalogix\GuardianTwoFactor\Notifications\TwoFactorSmsCodeNotification;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Support\Facades\Notification;

class TwoFactorDeliveryManager
{
    public function dispatch(
        Fortress $fortress,
        Authenticatable $user,
        TwoFactorMethod $method,
        string $code,
        string $context,
        ?Closure $sendEmailCodeUsing = null,
        ?Closure $sendSmsCodeUsing = null,
        ?Closure $resolveSmsRecipientUsing = null,
    ): void {
        match ($method) {
            TwoFactorMethod::Totp => null,
            TwoFactorMethod::Email => $this->dispatchEmail($fortress, $user, $code, $context, $sendEmailCodeUsing),
            TwoFactorMethod::Sms => $this->dispatchSms($fortress, $user, $code, $context, $sendSmsCodeUsing, $resolveSmsRecipientUsing),
        };
    }

    protected function dispatchEmail(Fortress $fortress, Authenticatable $user, string $code, string $context, ?Closure $sendEmailCodeUsing): void
    {
        $email = $this->resolveEmailRecipient($user);

        if (! is_string($email) || blank($email)) {
            throw TwoFactorDeliveryException::missingRecipient(TwoFactorMethod::Email);
        }

        if ($sendEmailCodeUsing instanceof Closure) {
            $sendEmailCodeUsing($user, $code, $context, $fortress, $email);

            return;
        }

        Notification::route('mail', $email)
            ->notify(app(TwoFactorCodeNotification::class, ['code' => $code, 'context' => $context]));
    }

    protected function dispatchSms(Fortress $fortress, Authenticatable $user, string $code, string $context, ?Closure $sendSmsCodeUsing, ?Closure $resolveSmsRecipientUsing): void
    {
        $recipient = $this->resolveSmsRecipient($user, $fortress, $resolveSmsRecipientUsing);

        if (! is_string($recipient) || blank($recipient)) {
            throw TwoFactorDeliveryException::missingRecipient(TwoFactorMethod::Sms);
        }

        if ($sendSmsCodeUsing instanceof Closure) {
            $sendSmsCodeUsing($user, $code, $context, $fortress, $recipient);

            return;
        }

        if (TwoFactorSmsCodeNotification::vonageMessageClass() !== null) {
            Notification::route('vonage', $recipient)
                ->notify(app(TwoFactorSmsCodeNotification::class, ['code' => $code, 'context' => $context]));

            return;
        }

        // What is missing is for whoever runs the application: the user is only told the code can't be sent.
        report(TwoFactorConfigurationException::smsWithoutChannel($fortress->getId()));

        throw TwoFactorDeliveryException::unavailableMethod(TwoFactorMethod::Sms);
    }

    protected function resolveEmailRecipient(Authenticatable $user): ?string
    {
        if (method_exists($user, 'getEmailForVerification')) {
            $email = $user->getEmailForVerification();

            if (filled($email)) {
                return $email;
            }
        }

        $value = $user->email ?? null;

        return is_string($value) && filled($value) ? $value : null;
    }

    protected function resolveSmsRecipient(Authenticatable $user, Fortress $fortress, ?Closure $resolveSmsRecipientUsing = null): ?string
    {
        if ($resolveSmsRecipientUsing instanceof Closure) {
            $resolved = $resolveSmsRecipientUsing($user, $fortress);

            return is_string($resolved) && filled($resolved) ? $resolved : null;
        }

        $confirmed = app(TwoFactorUser::class)->getTwoFactorPhone($user);

        if ($confirmed !== null) {
            return $confirmed;
        }

        foreach (['phone_number', 'phone'] as $attribute) {
            $value = $user->{$attribute} ?? null;

            if (is_string($value) && filled($value)) {
                return $value;
            }
        }

        return null;
    }
}

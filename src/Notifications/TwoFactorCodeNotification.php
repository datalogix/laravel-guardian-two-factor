<?php

namespace Datalogix\GuardianTwoFactor\Notifications;

use Datalogix\GuardianTwoFactor\Notifications\Concerns\HasTwoFactorCodeContext;
use Datalogix\GuardianTwoFactor\Notifications\Concerns\QueuesTwoFactorCode;
use Illuminate\Bus\Queueable;
use Illuminate\Contracts\Queue\ShouldBeEncrypted;
use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Notifications\Messages\MailMessage;
use Illuminate\Notifications\Notification;

class TwoFactorCodeNotification extends Notification implements ShouldBeEncrypted, ShouldQueue
{
    use HasTwoFactorCodeContext;
    use Queueable;
    use QueuesTwoFactorCode;

    public function __construct(
        public readonly string $code,
        protected string $context,
    ) {
        $this->queueTwoFactorCode();
    }

    /**
     * @return list<string>
     */
    public function via(object $notifiable): array
    {
        return ['mail'];
    }

    public function toMail(object $notifiable): MailMessage
    {
        return (new MailMessage)
            ->subject(__('Your two-factor authentication code'))
            ->greeting(__('Hello!'))
            ->line(
                $this->isSetupContext()
                    ? __('Use the verification code below to finish setting up two-factor authentication for your account.')
                    : __('Use the verification code below to complete your login.')
            )
            ->line(__('Verification code: :code', ['code' => $this->code]))
            ->line(__('This code will expire shortly.'))
            ->line(__("If you didn't request this code, no action is needed — you can safely ignore this email."));
    }
}

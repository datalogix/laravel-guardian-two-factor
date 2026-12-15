<?php

namespace Datalogix\GuardianTwoFactor\Notifications;

use Datalogix\GuardianTwoFactor\Notifications\Concerns\HasTwoFactorCodeContext;
use Datalogix\GuardianTwoFactor\Notifications\Concerns\QueuesTwoFactorCode;
use Illuminate\Bus\Queueable;
use Illuminate\Contracts\Queue\ShouldBeEncrypted;
use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Notifications\Notification;

class TwoFactorSmsCodeNotification extends Notification implements ShouldBeEncrypted, ShouldQueue
{
    use HasTwoFactorCodeContext;
    use Queueable;
    use QueuesTwoFactorCode;

    private static ?string $messageClass = null;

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
        return ['vonage'];
    }

    /**
     * The message the SMS is built with, while it exists: by default the `VonageMessage` of
     * laravel/vonage-notification-channel. `null` goes back to it.
     *
     * @param  class-string|null  $class
     */
    public static function vonageMessageUsing(?string $class): void
    {
        self::$messageClass = $class;
    }

    /**
     * @return class-string|null Null when the channel isn't installed.
     */
    public static function vonageMessageClass(): ?string
    {
        $class = self::$messageClass ?? 'Illuminate\\Notifications\\Messages\\VonageMessage';

        return class_exists($class) ? $class : null;
    }

    public function toVonage(object $notifiable): mixed
    {
        $messageClass = static::vonageMessageClass();

        if ($messageClass === null) {
            return null;
        }

        $content = $this->isSetupContext()
            ? __('Your two-factor setup code is: :code', ['code' => $this->code])
            : __('Your two-factor login code is: :code', ['code' => $this->code]);

        return (new $messageClass)->content($content);
    }
}

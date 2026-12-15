<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\TwoFactor;

use Datalogix\Guardian\Fortress;
use Datalogix\GuardianTwoFactor\Enums\TwoFactorMethod;
use Datalogix\GuardianTwoFactor\Exceptions\TwoFactorDeliveryException;
use Datalogix\GuardianTwoFactor\Notifications\TwoFactorCodeNotification;
use Datalogix\GuardianTwoFactor\Notifications\TwoFactorSmsCodeNotification;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TwoFactorDeliveryManager;
use Datalogix\GuardianTwoFactor\Tests\Fixtures\FakeVonageMessage;
use Illuminate\Support\Facades\Notification;

function deliveryManager(): TwoFactorDeliveryManager
{
    return app(TwoFactorDeliveryManager::class);
}

test('the TOTP method dispatches nothing', function () {
    Notification::fake();

    deliveryManager()->dispatch(Fortress::make()->basic(), $this->createUser(), TwoFactorMethod::Totp, '123456', 'challenge');

    Notification::assertNothingSent();
});

test('the email method notifies the e-mail of the user', function () {
    Notification::fake();

    $user = $this->createUser(['email' => 'code@example.com']);

    deliveryManager()->dispatch(Fortress::make()->basic(), $user, TwoFactorMethod::Email, '123456', 'challenge');

    Notification::assertSentOnDemand(
        TwoFactorCodeNotification::class,
        fn ($notification, $channels, $notifiable): bool => $notifiable->routes['mail'] === 'code@example.com'
    );
});

test('the email method uses a custom sender when given', function () {
    $called = false;
    $user = $this->createUser();

    deliveryManager()->dispatch(
        Fortress::make()->basic(),
        $user,
        TwoFactorMethod::Email,
        '123456',
        'challenge',
        sendEmailCodeUsing: function ($sentUser, $code, $context, $fortress, $email) use (&$called, $user) {
            $called = true;
            expect($sentUser->is($user))->toBeTrue()
                ->and($code)->toBe('123456');
        },
    );

    expect($called)->toBeTrue();
});

test('the email method throws when no recipient can be resolved', function () {
    $user = $this->createUser(['email' => '']);

    expect(fn () => deliveryManager()->dispatch(Fortress::make()->basic(), $user, TwoFactorMethod::Email, '123456', 'challenge'))
        ->toThrow(TwoFactorDeliveryException::class, TwoFactorDeliveryException::missingRecipient(TwoFactorMethod::Email)->getMessage());
});

test('the SMS method throws without the vonage channel', function () {
    $user = $this->createUser();
    $user->setAttribute('phone', '+15551234567');

    expect(fn () => deliveryManager()->dispatch(Fortress::make()->basic(), $user, TwoFactorMethod::Sms, '123456', 'challenge'))
        ->toThrow(TwoFactorDeliveryException::class, TwoFactorDeliveryException::unavailableMethod(TwoFactorMethod::Sms)->getMessage());
});

test('the SMS method throws when no recipient can be resolved', function () {
    $user = $this->createUser();

    expect(fn () => deliveryManager()->dispatch(Fortress::make()->basic(), $user, TwoFactorMethod::Sms, '123456', 'challenge'))
        ->toThrow(TwoFactorDeliveryException::class, TwoFactorDeliveryException::missingRecipient(TwoFactorMethod::Sms)->getMessage());
});

test('the SMS method uses a custom sender when given', function () {
    $called = false;

    deliveryManager()->dispatch(
        Fortress::make()->basic(),
        $this->createUser(),
        TwoFactorMethod::Sms,
        '123456',
        'challenge',
        sendSmsCodeUsing: function ($sentUser, $code, $context, $fortress, $recipient) use (&$called) {
            $called = true;
        },
        resolveSmsRecipientUsing: fn ($user, $fortress): string => '+15551234567',
    );

    expect($called)->toBeTrue();
});

test('the SMS method notifies through vonage when the channel is installed', function () {
    TwoFactorSmsCodeNotification::vonageMessageUsing(FakeVonageMessage::class);
    Notification::fake();

    $user = $this->createUser();
    $user->setAttribute('phone', '+15551234567');

    deliveryManager()->dispatch(Fortress::make()->basic(), $user, TwoFactorMethod::Sms, '123456', 'challenge');

    Notification::assertSentOnDemand(
        TwoFactorSmsCodeNotification::class,
        fn ($notification, $channels, $notifiable): bool => $notifiable->routes['vonage'] === '+15551234567'
    );
});

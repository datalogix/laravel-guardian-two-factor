<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\Notifications;

use Datalogix\GuardianTwoFactor\Notifications\TwoFactorCodeNotification;
use Datalogix\GuardianTwoFactor\Notifications\TwoFactorSmsCodeNotification;
use Datalogix\GuardianTwoFactor\Tests\Fixtures\FakeVonageMessage;
use Illuminate\Contracts\Queue\ShouldQueue;

test('the code notification is queued and sent by mail', function () {
    $notification = new TwoFactorCodeNotification('123456', 'challenge');

    expect($notification)->toBeInstanceOf(ShouldQueue::class)
        ->and($notification->via($this->createUser()))->toBe(['mail']);

    $mail = $notification->toMail($this->createUser());
    expect(implode(' ', $mail->introLines + $mail->outroLines))->toContain('123456');
});

test('the code mail mentions the setup in the setup context', function () {
    $mail = (new TwoFactorCodeNotification('654321', 'setup'))->toMail($this->createUser());

    expect(implode(' ', $mail->introLines))->toContain('finish setting up two-factor authentication');
});

test('the SMS notification goes through vonage', function () {
    expect((new TwoFactorSmsCodeNotification('123456', 'challenge'))->via($this->createUser()))->toBe(['vonage']);
});

test('the SMS notification builds nothing without the vonage channel', function () {
    // VonageMessage does not exist here: toVonage() must degrade gracefully.
    expect((new TwoFactorSmsCodeNotification('123456', 'challenge'))->toVonage($this->createUser()))->toBeNull();
});

test('the SMS notification builds a vonage message when the channel is installed', function () {
    TwoFactorSmsCodeNotification::vonageMessageUsing(FakeVonageMessage::class);

    $message = (new TwoFactorSmsCodeNotification('123456', 'challenge'))->toVonage($this->createUser());

    expect($message)->toBeInstanceOf(FakeVonageMessage::class)
        ->and($message->content)->toContain('123456');
});

test('the vonage message mentions the setup in the setup context', function () {
    TwoFactorSmsCodeNotification::vonageMessageUsing(FakeVonageMessage::class);

    $message = (new TwoFactorSmsCodeNotification('654321', 'setup'))->toVonage($this->createUser());

    expect($message->content)->toContain('two-factor setup code');
});

<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\TwoFactor;

use Datalogix\Guardian\Fortress;
use Datalogix\GuardianTwoFactor\Enums\TwoFactorMethod;
use Datalogix\GuardianTwoFactor\Notifications\TwoFactorSmsCodeNotification;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TwoFactorDeliveryManager;
use Illuminate\Contracts\Queue\ShouldBeEncrypted;
use Illuminate\Notifications\Events\NotificationSent;
use Illuminate\Support\Facades\Crypt;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Schema;

// The two-factor codes go through a real (database) queue, as in production.

beforeEach(function () {
    Schema::create('jobs', function ($table) {
        $table->bigIncrements('id');
        $table->string('queue')->index();
        $table->longText('payload');
        $table->unsignedTinyInteger('attempts');
        $table->unsignedInteger('reserved_at')->nullable();
        $table->unsignedInteger('available_at');
        $table->unsignedInteger('created_at');
    });

    config(['queue.default' => 'database', 'mail.default' => 'array']);
});

function sendCode(string $code = '482913'): void
{
    app(TwoFactorDeliveryManager::class)->dispatch(
        Fortress::make()->basic(),
        test()->createUser(),
        TwoFactorMethod::Email,
        $code,
        'challenge',
    );
}

/**
 * @return array<int, string> the subjects of the e-mails sent while the queue ran
 */
function runTheQueue(): array
{
    $subjects = [];
    Event::listen(NotificationSent::class, function (NotificationSent $event) use (&$subjects) {
        $subjects[] = $event->notification->toMail($event->notifiable)->subject;
    });

    test()->artisan('queue:work', ['connection' => 'database', '--once' => true, '--queue' => 'default,two-factor'])->assertExitCode(0);

    return $subjects;
}

test('the code is not readable in the queue', function () {
    sendCode('482913');

    $payload = DB::table('jobs')->value('payload');

    expect($payload)->not->toBeNull();
    expect($payload)->not->toContain('482913');
    expect(Crypt::decryptString(json_decode($payload, true)['data']['command']))->toContain('482913');
});

test('the code is sent in the language of the request that asked for it', function () {
    app()->setLocale('pt_BR');
    sendCode();

    // The worker speaks the default language of the application.
    app()->setLocale('en');

    expect(runTheQueue())->toBe(['Seu código de autenticação de dois fatores']);
});

test('the codes can have a queue of their own', function () {
    config(['guardian.queues.codes.queue' => 'two-factor']);

    sendCode();

    expect(DB::table('jobs')->value('queue'))->toBe('two-factor');
    expect(runTheQueue())->toHaveCount(1);
});

test('the codes can be sent right away', function () {
    config(['guardian.queues.codes.connection' => 'sync']);
    $sent = 0;
    Event::listen(NotificationSent::class, function () use (&$sent) {
        $sent++;
    });

    sendCode();

    expect($sent)->toBe(1);
    expect(DB::table('jobs')->count())->toBe(0);
});

test('the SMS code is queued the same way', function () {
    config(['guardian.queues.codes.connection' => 'redis', 'guardian.queues.codes.queue' => 'two-factor']);
    app()->setLocale('pt_BR');

    $notification = new TwoFactorSmsCodeNotification('482913', 'challenge');

    expect($notification)->toBeInstanceOf(ShouldBeEncrypted::class);
    expect($notification->locale)->toBe('pt_BR');
    expect($notification->connection)->toBe('redis');
    expect($notification->queue)->toBe('two-factor');
});

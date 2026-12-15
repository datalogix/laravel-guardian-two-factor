<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\TwoFactor;

use Datalogix\Guardian\Fortress;
use Datalogix\GuardianTwoFactor\Actions\PrepareTwoFactorSetup;
use Datalogix\GuardianTwoFactor\Enums\TwoFactorMethod;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TwoFactorSetupContext;
use Datalogix\GuardianTwoFactor\Tests\Concerns\LogsInToSetUpAPhone;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Support\Facades\Schema;

use function Orchestra\Testbench\Pest\defineEnvironment;

uses(LogsInToSetUpAPhone::class);

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [Fortress::make()->basic()->plugin(TwoFactorPlugin::make(
        method: 'sms',
        sendSmsCodeUsing: fn ($user, string $code, string $context, $fortress, string $recipient) => $this->sent[] = [$recipient, $code],
        resolveSmsRecipientUsing: fn ($user) => '+15550009999',
    ))]);
});

beforeEach(function () {
    // Each SMS sent: the number and the code.
    $this->sent = [];
    // Where an application may keep a number of its own.
    Schema::table('users', function ($table) {
        $table->string('phone')->nullable();
        $table->string('phone_number')->nullable();
    });
});

test('a number the application gives is not asked for', function () {
    $user = $this->authenticatedUser();

    expect(TwoFactorPlugin::get()->asksForTwoFactorPhone())->toBeFalse();

    app(PrepareTwoFactorSetup::class)($user, TwoFactorMethod::Sms);

    expect($this->sent[0][0])->toBe('+15550009999');
});

test('no number is shown when the application gives it', function () {
    expect(app(TwoFactorSetupContext::class)->maskedPhone($this->authenticatedUser()))->toBeNull();
});

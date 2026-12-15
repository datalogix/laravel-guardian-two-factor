<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\TwoFactor;

use Datalogix\Guardian\Fortress;
use Datalogix\GuardianTwoFactor\Actions\PrepareTwoFactorSetup;
use Datalogix\GuardianTwoFactor\Enums\TwoFactorMethod;
use Datalogix\GuardianTwoFactor\Tests\Concerns\LogsInToSetUpAPhone;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Support\Facades\Schema;

use function Orchestra\Testbench\Pest\defineEnvironment;

uses(LogsInToSetUpAPhone::class);

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [Fortress::make()->basic()->plugin(TwoFactorPlugin::make(
        method: 'sms',
        sendSmsCodeUsing: fn ($user, string $code, string $context, $fortress, string $recipient) => $this->sent[] = [$recipient, $code],
        phoneCountryCode: '55',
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

test('a local number takes the country of the plugin', function () {
    $user = $this->authenticatedUser();

    app(PrepareTwoFactorSetup::class)($user, TwoFactorMethod::Sms, '(11) 99999-0000');

    expect($this->sent[0][0])->toBe('+5511999990000');
});

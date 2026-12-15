<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\TwoFactor;

use Datalogix\Guardian\Events\AccountEventRecorded;
use Datalogix\Guardian\Events\CollectingUserData;
use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\GuardianTwoFactor\Actions\DisableTwoFactor;
use Datalogix\GuardianTwoFactor\Actions\EnableTwoFactor;
use Datalogix\GuardianTwoFactor\Actions\PrepareTwoFactorSetup;
use Datalogix\GuardianTwoFactor\Enums\TwoFactorAccountEvent;
use Datalogix\GuardianTwoFactor\Enums\TwoFactorMethod;
use Datalogix\GuardianTwoFactor\Exceptions\TwoFactorConfigurationException;
use Datalogix\GuardianTwoFactor\Exceptions\TwoFactorSetupException;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\PhoneNumber;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TwoFactorSetupContext;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TwoFactorUser;
use Datalogix\GuardianTwoFactor\Tests\Concerns\LogsInToSetUpAPhone;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Schema;

use function Orchestra\Testbench\Pest\defineEnvironment;

uses(LogsInToSetUpAPhone::class);

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [Fortress::make()->basic()->plugin(TwoFactorPlugin::make(
        method: 'sms',
        sendSmsCodeUsing: fn ($user, string $code, string $context, $fortress, string $recipient) => $this->sent[] = [$recipient, $code],
        rememberOnDevice: true,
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

function enabledBySms(Model $user, string $phone): void
{
    app(PrepareTwoFactorSetup::class)($user, TwoFactorMethod::Sms, $phone);
    $sent = test()->sent;
    app(EnableTwoFactor::class)($user, ['code' => end($sent)[1]]);
    test()->sent = [];
}

test('a number is kept in E.164', function (?string $countryCode, string $typed, ?string $expected) {
    expect(PhoneNumber::normalize($typed, $countryCode))->toBe($expected);
})->with([
    'international' => [null, '+1 (555) 123-4567', '+15551234567'],
    'with dots' => [null, '+44 20.7946.0958', '+442079460958'],
    'without the country' => [null, '555 123 4567', null],
    'local, with the country given' => ['55', '(11) 99999-0000', '+5511999990000'],
    'local, with a leading zero' => ['55', '011 99999-0000', '+5511999990000'],
    'international, with another country given' => ['55', '+1 555 123 4567', '+15551234567'],
    'the country without the plus' => ['55', '5511999990000', '+5511999990000'],
    'a landline with the country without the plus' => ['55', '551133330000', '+551133330000'],
    'local, of the area code equal to the country' => ['55', '(55) 99999-0000', '+5555999990000'],
    'the plus in parentheses' => ['55', '(+55) 11 99999-0000', '+5511999990000'],
    'the country without the plus, of varying lengths' => ['49', '4915112345678', '+494915112345678'],
    'letters' => [null, '+1 555 CALL ME', null],
    'too short' => [null, '+1 555', null],
    'empty' => [null, '', null],
]);

test('the locale gives no country', function () {
    app()->setLocale('pt_PT');

    expect(PhoneNumber::normalize('912 345 678'))->toBeNull();
});

test('without a country a local number is refused', function () {
    app()->setLocale('pt_BR');
    $user = $this->authenticatedUser();

    try {
        app(PrepareTwoFactorSetup::class)($user, TwoFactorMethod::Sms, '(11) 99999-0000');
        $this->fail('The number should have been refused.');
    } catch (TwoFactorSetupException $exception) {
        expect($exception->errors()['phone'])->toBe(['Digite um número de celular válido, com o código do país.']);
    }

    expect($this->sent)->toBe([]);
});

test('the country code may start with a plus', function () {
    expect(TwoFactorPlugin::get()->configure(phoneCountryCode: '+55')->getTwoFactorPhoneCountryCode())->toBe('55');
});

test('without the option the country code comes from the config', function () {
    config(['guardian-two-factor.phone_country_code' => '+351']);

    expect(TwoFactorPlugin::get()->getTwoFactorPhoneCountryCode())->toBe('351');
    expect(TwoFactorPlugin::get()->configure(phoneCountryCode: '55')->getTwoFactorPhoneCountryCode())->toBe('55');
});

test('a country code that is not one is refused', function () {
    $this->expectException(TwoFactorConfigurationException::class);
    $this->expectExceptionMessage('takes [055] as the country calling code');

    TwoFactorPlugin::get()->configure(phoneCountryCode: '055');
});

test('the mask shows the last digits', function () {
    expect(PhoneNumber::mask('+5511999990000'))->toBe('•••• 0000');
    expect(PhoneNumber::mask(null))->toBeNull();
});

test('the setup code goes to the number typed', function () {
    $user = $this->authenticatedUser(['phone' => '+15550001111']);

    app(PrepareTwoFactorSetup::class)($user, TwoFactorMethod::Sms, '+1 555 123 4567');

    expect($this->sent[0][0])->toBe('+15551234567');
    expect($user->fresh()->two_factor_phone)->toBeNull();
});

test('the number is saved once its code confirms it', function () {
    $user = $this->authenticatedUser();
    app(PrepareTwoFactorSetup::class)($user, TwoFactorMethod::Sms, '+1 555 123 4567');

    app(EnableTwoFactor::class)($user, ['code' => $this->sent[0][1]]);

    expect($user->fresh()->two_factor_phone)->toBe('+15551234567');
});

test('a wrong code saves no number', function () {
    $user = $this->authenticatedUser();
    app(PrepareTwoFactorSetup::class)($user, TwoFactorMethod::Sms, '+1 555 123 4567');
    $wrong = $this->sent[0][1] === '000000' ? '111111' : '000000';

    try {
        app(EnableTwoFactor::class)($user, ['code' => $wrong]);
    } catch (TwoFactorSetupException) {
    }

    expect($user->fresh()->two_factor_phone)->toBeNull();
});

test('a number that is not one is refused before anything is sent', function () {
    $user = $this->authenticatedUser();

    try {
        app(PrepareTwoFactorSetup::class)($user, TwoFactorMethod::Sms, '12');
        $this->fail('The number should have been refused.');
    } catch (TwoFactorSetupException $exception) {
        expect($exception->errors())->toHaveKey('phone');
    }

    expect($this->sent)->toBe([]);
    expect(TwoFactorPlugin::get()->getTwoFactorSetupSession())->toBeNull();
});

test('without a number typed the confirmed one is used', function () {
    $user = $this->authenticatedUser(['two_factor_phone' => '+15551234567']);

    app(PrepareTwoFactorSetup::class)($user, TwoFactorMethod::Sms);

    expect($this->sent[0][0])->toBe('+15551234567');
});

test('the challenge sends to the confirmed number first', function () {
    $user = $this->authenticatedUser(['phone' => '+15550001111']);
    enabledBySms($user, '+15551234567');

    TwoFactorPlugin::get()->dispatchTwoFactorCode($user->fresh(), TwoFactorMethod::Sms, '123456', 'challenge');

    expect($this->sent)->toBe([['+15551234567', '123456']]);
});

test('the challenge falls back to the number the application keeps', function () {
    $user = $this->createUser(['phone_number' => '+15550002222']);

    TwoFactorPlugin::get()->dispatchTwoFactorCode($user, TwoFactorMethod::Sms, '123456', 'challenge');

    expect($this->sent[0][0])->toBe('+15550002222');
});

test('a new number takes the place of the old one once confirmed', function () {
    $user = $this->authenticatedUser();
    enabledBySms($user, '+15551234567');

    app(PrepareTwoFactorSetup::class)($user->fresh(), TwoFactorMethod::Sms, '+15557654321');

    expect($this->sent[0][0])->toBe('+15557654321');
    expect($user->fresh()->two_factor_phone)->toBe('+15551234567');

    app(EnableTwoFactor::class)($user->fresh(), ['code' => $this->sent[0][1]]);

    expect($user->fresh()->two_factor_phone)->toBe('+15557654321');
});

test('a new number keeps the secret the recovery codes and the trusted devices', function () {
    $user = $this->authenticatedUser();
    enabledBySms($user, '+15551234567');
    $before = $user->fresh();
    TwoFactorPlugin::get()->rememberTwoFactorOnCurrentDevice($before);

    app(PrepareTwoFactorSetup::class)($before, TwoFactorMethod::Sms, '+15557654321');
    $recoveryCodes = app(EnableTwoFactor::class)($user->fresh(), ['code' => $this->sent[0][1]]);

    $after = $user->fresh();
    expect($recoveryCodes)->toBe([]);
    expect($after->two_factor_secret)->toBe($before->two_factor_secret);
    expect($after->two_factor_recovery_codes)->toBe($before->two_factor_recovery_codes);
    expect($after->two_factor_confirmed_at)->toBe($before->two_factor_confirmed_at);
    expect(TwoFactorPlugin::get()->listTrustedTwoFactorDevices($after))->toHaveCount(1);
    expect(TwoFactorPlugin::get()->getTwoFactorSetupSession())->toBeNull();
});

test('a new number is recorded with both numbers masked', function () {
    $user = $this->authenticatedUser();
    enabledBySms($user, '+15551234567');
    $recorded = [];
    Event::listen(AccountEventRecorded::class, function (AccountEventRecorded $event) use (&$recorded) {
        $recorded[] = $event;
    });

    app(PrepareTwoFactorSetup::class)($user->fresh(), TwoFactorMethod::Sms, '+15557654321');
    app(EnableTwoFactor::class)($user->fresh(), ['code' => $this->sent[0][1]]);

    expect($recorded)->toHaveCount(1);
    expect($recorded[0]->type)->toBe(TwoFactorAccountEvent::TwoFactorPhoneChanged);
    expect($recorded[0]->details)->toBe(['from' => '•••• 4567', 'to' => '•••• 4321']);
    expect($recorded[0]->type->describe($recorded[0]->details))->toBe('Two-factor number changed from •••• 4567 to •••• 4321');
    expect($recorded[0]->type->isSecurityEvent())->toBeTrue();
});

test('the same number again changes nothing', function () {
    $user = $this->authenticatedUser();
    enabledBySms($user, '+15551234567');
    $recorded = [];
    Event::listen(AccountEventRecorded::class, function (AccountEventRecorded $event) use (&$recorded) {
        $recorded[] = $event;
    });

    app(PrepareTwoFactorSetup::class)($user->fresh(), TwoFactorMethod::Sms, '+15551234567');
    app(EnableTwoFactor::class)($user->fresh(), ['code' => $this->sent[0][1]]);

    expect($recorded)->toBe([]);
    expect($user->fresh()->two_factor_phone)->toBe('+15551234567');
});

test('without a column for the number nothing is sent', function () {
    config()->set('guardian-two-factor.columns.phone', 'missing_two_factor_phone');
    $user = $this->authenticatedUser();

    try {
        app(PrepareTwoFactorSetup::class)($user, TwoFactorMethod::Sms, '+15551234567');
        $this->fail('The setup should have been refused.');
    } catch (TwoFactorSetupException $exception) {
        expect($exception->errors()['phone'])->toBe(['We could not save your mobile number, so two-factor authentication by SMS is not available. Please try again later.']);
    }

    expect($this->sent)->toBe([]);
    expect(TwoFactorPlugin::get()->getTwoFactorSetupSession())->toBeNull();
});

test('a column gone since the code was sent enables nothing', function () {
    $user = $this->authenticatedUser();
    app(PrepareTwoFactorSetup::class)($user, TwoFactorMethod::Sms, '+15551234567');
    config()->set('guardian-two-factor.columns.phone', 'missing_two_factor_phone');

    try {
        app(EnableTwoFactor::class)($user, ['code' => $this->sent[0][1]]);
        $this->fail('The setup should have been refused.');
    } catch (TwoFactorSetupException $exception) {
        expect($exception->errors())->toHaveKey('phone');
    }

    expect($user->fresh()->two_factor_secret)->toBeNull();
    expect(TwoFactorPlugin::get()->getTwoFactorSetupSession())->toBeNull();
});

test('disabling forgets the number', function () {
    $user = $this->authenticatedUser();
    enabledBySms($user, '+15551234567');

    app(DisableTwoFactor::class)($user->fresh());

    expect($user->fresh()->two_factor_phone)->toBeNull();
});

test('the data export gets the number', function () {
    $user = $this->authenticatedUser();
    enabledBySms($user, '+15551234567');

    event($collecting = new CollectingUserData(Guardian::getDefaultFortress(), $user->fresh()));

    expect($collecting->sections()['two-factor']['phone'])->toBe('+15551234567');
});

test('an unreadable secret is replaced by a setup by SMS', function () {
    $user = $this->authenticatedUser();
    enabledBySms($user, '+15551234567');
    DB::table('users')->where('id', $user->id)->update(['two_factor_secret' => 'not-encrypted-data']);
    // Scoped: a fresh one, like a new request, does not hold the old secret.
    $this->app->forgetInstance(TwoFactorUser::class);
    $user = $user->fresh();
    $this->actingAs($user);

    expect(app(TwoFactorSetupContext::class)->maskedPhone($user))->toBeNull();

    app(PrepareTwoFactorSetup::class)($user, TwoFactorMethod::Sms, '+15557654321');
    app(EnableTwoFactor::class)($user, ['code' => end($this->sent)[1]]);

    expect($user->fresh()->two_factor_phone)->toBe('+15557654321');
    expect(app(TwoFactorUser::class)->getTwoFactorMethod($user->fresh(), Guardian::getCurrentOrDefaultFortress())->value)->toBe('sms');
});

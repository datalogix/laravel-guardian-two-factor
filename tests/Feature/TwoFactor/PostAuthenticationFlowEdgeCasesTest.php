<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\TwoFactor;

use Datalogix\Guardian\Actions\Login;
use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\GuardianTwoFactor\Actions\EnableTwoFactor;
use Datalogix\GuardianTwoFactor\Actions\PrepareTwoFactorSetup;
use Datalogix\GuardianTwoFactor\Enums\TwoFactorMethod;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Notification;
use Illuminate\Validation\ValidationException;

use function Orchestra\Testbench\Pest\defineEnvironment;

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [Fortress::make()->basic()->plugin(TwoFactorPlugin::make(method: TwoFactorMethod::Email, twoFactorChallengeResendMaxAttempts: 1))]);
});

test('login surfaces a friendly error when the challenge start is rate limited', function () {
    Notification::fake();

    $user = $this->createUser(['password' => Hash::make('secret123')]);
    $this->actingAs($user);
    Guardian::markPasswordConfirmed();
    $setup = app(PrepareTwoFactorSetup::class)($user, TwoFactorMethod::Email);
    $code = $this->lastDeliveredCode();
    app(EnableTwoFactor::class)($user, ['code' => $code]);
    $this->app['auth']->guard()->logout();
    session()->flush();

    // The first login uses the one allowed send.
    app(Login::class)(['identifier' => $user->email, 'password' => 'secret123']);

    TwoFactorPlugin::get()->clearTwoFactorChallenge();

    $this->expectException(ValidationException::class);

    try {
        app(Login::class)(['identifier' => $user->email, 'password' => 'secret123']);
    } catch (ValidationException $exception) {
        expect($exception->errors())->toHaveKey('identifier');

        throw $exception;
    }
});

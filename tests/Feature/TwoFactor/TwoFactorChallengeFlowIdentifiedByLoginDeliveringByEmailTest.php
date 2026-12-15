<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\TwoFactor;

use Datalogix\Guardian\Actions\Login;
use Datalogix\Guardian\Enums\Identifier;
use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\GuardianTwoFactor\Actions\EnableTwoFactor;
use Datalogix\GuardianTwoFactor\Actions\PrepareTwoFactorSetup;
use Datalogix\GuardianTwoFactor\Enums\TwoFactorMethod;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Support\Facades\Hash;
use Illuminate\Validation\ValidationException;

use function Orchestra\Testbench\Pest\defineEnvironment;

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [Fortress::make()->basic()->identifierType(Identifier::LoginName)->plugin(TwoFactorPlugin::make(method: TwoFactorMethod::Email))]);
});

test('login surfaces a friendly error when the challenge code cannot be delivered', function () {
    $user = $this->createUser(['password' => Hash::make('secret123'), 'login' => 'jdoe-account']);
    $this->actingAs($user);
    Guardian::markPasswordConfirmed();
    $setup = app(PrepareTwoFactorSetup::class)($user, TwoFactorMethod::Email);
    $code = $this->lastDeliveredCode();
    app(EnableTwoFactor::class)($user, ['code' => $code]);
    $this->app['auth']->guard()->logout();
    session()->flush();

    // No email column value means the challenge code has nowhere to be delivered.
    $user->forceFill(['email' => ''])->saveQuietly();

    $this->expectException(ValidationException::class);

    try {
        app(Login::class)(['identifier' => 'jdoe-account', 'password' => 'secret123']);
    } catch (ValidationException $exception) {
        expect($exception->errors())->toHaveKey('identifier');

        throw $exception;
    } finally {
        expect(TwoFactorPlugin::get()->hasPendingTwoFactorChallenge())->toBeFalse();
    }
});

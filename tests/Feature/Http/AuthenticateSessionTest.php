<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\Http;

use Datalogix\Guardian\Actions\Login;
use Datalogix\Guardian\Actions\ResetPassword;
use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Password;

use function Orchestra\Testbench\Pest\defineEnvironment;

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [Fortress::make()->basic()->plugin(TwoFactorPlugin::make(rememberOnDevice: true))]);
});

function authenticatedUser()
{
    $user = test()->createUser(['password' => Hash::make('old-password')]);

    app(Login::class)(['identifier' => $user->email, 'password' => 'old-password']);

    return $user;
}

function resetThePasswordOf($user): void
{
    app(ResetPassword::class)([
        'token' => Password::broker()->createToken($user),
        'identifier' => $user->email,
        'password' => 'NewPassword123!',
        'password_confirmation' => 'NewPassword123!',
    ]);
}

test('resetting the password logs the session out of the two-factor setup too', function () {
    // The setup route cannot carry the auth middleware: it also serves a user still logging in.
    $user = authenticatedUser();
    Auth::forgetGuards();
    $this->get(TwoFactorPlugin::get()->getTwoFactorSetupFeature()->getUrl())->assertOk();

    resetThePasswordOf($user);
    Auth::forgetGuards();

    $this->get(TwoFactorPlugin::get()->getTwoFactorSetupFeature()->getUrl())->assertRedirect(Guardian::getLoginFeature()->getUrl());
    $this->assertGuest();
});

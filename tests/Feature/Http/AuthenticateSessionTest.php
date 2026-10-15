<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\Http;

use Datalogix\Guardian\Actions\Login;
use Datalogix\Guardian\Actions\ResetPassword;
use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\GuardianPluginKit\Testing\Attributes\WithFortresses;
use Datalogix\GuardianTwoFactor\Tests\TestCase;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Password;

class AuthenticateSessionTest extends TestCase
{
    protected function signedInUser()
    {
        $user = $this->createUser(['password' => Hash::make('old-password')]);

        app(Login::class)(['login' => $user->email, 'password' => 'old-password']);

        return $user;
    }

    protected function resetThePasswordOf($user): void
    {
        app(ResetPassword::class)([
            'token' => Password::broker()->createToken($user),
            'login' => $user->email,
            'password' => 'NewPassword123!',
            'password_confirmation' => 'NewPassword123!',
        ]);
    }

    protected function withTwoFactor(): array
    {
        return [Fortress::make()->basic()->plugin(TwoFactorPlugin::make(rememberOnDevice: true))];
    }

    #[WithFortresses('withTwoFactor')]
    public function test_resetting_the_password_signs_the_session_out_of_the_two_factor_setup_too(): void
    {
        // The setup route cannot carry the auth middleware: it also serves a user still signing in.
        $user = $this->signedInUser();
        Auth::forgetGuards();
        $this->get(TwoFactorPlugin::get()->getTwoFactorSetupFeature()->getUrl())->assertOk();

        $this->resetThePasswordOf($user);
        Auth::forgetGuards();

        $this->get(TwoFactorPlugin::get()->getTwoFactorSetupFeature()->getUrl())->assertRedirect(Guardian::getLoginFeature()->getUrl());
        $this->assertGuest();
    }
}

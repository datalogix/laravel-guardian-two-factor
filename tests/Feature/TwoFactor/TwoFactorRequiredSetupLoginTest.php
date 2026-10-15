<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\TwoFactor;

use Datalogix\Guardian\Actions\Login;
use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\Guardian\Support\AuthenticationFlowResult;
use Datalogix\GuardianTwoFactor\Enums\TwoFactorMethod;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TwoFactorUser;
use Datalogix\GuardianTwoFactor\Tests\TestCase;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;
use Illuminate\Validation\ValidationException;

class TwoFactorRequiredSetupLoginTest extends TestCase
{
    protected function fortresses(): array
    {
        return [Fortress::make()->basic()->plugin(TwoFactorPlugin::make(requireSetupOnLogin: true))->passwordUpdate()];
    }

    public function test_login_requires_two_factor_setup_when_it_has_not_been_enabled_yet(): void
    {
        $user = $this->createUser(['password' => Hash::make('secret123')]);

        $result = app(Login::class)(['login' => $user->email, 'password' => 'secret123']);

        $this->assertEquals(AuthenticationFlowResult::pending('two-factor-setup'), $result);
        $this->assertFalse(Guardian::isAuthenticated());
        $this->assertTrue(TwoFactorPlugin::get()->hasPendingTwoFactorSetup());
    }

    public function test_login_reports_a_friendly_error_when_the_stored_secret_cannot_be_decrypted(): void
    {
        $user = $this->createUser(['password' => Hash::make('secret123')]);
        DB::table('users')->where('id', $user->id)->update(['two_factor_secret' => 'not-encrypted-data']);

        $this->expectException(ValidationException::class);

        try {
            app(Login::class)(['login' => $user->email, 'password' => 'secret123']);
        } catch (ValidationException $exception) {
            $this->assertStringContainsString('could not be verified', $exception->errors()['login'][0]);

            throw $exception;
        }
    }

    public function test_a_session_that_did_not_sign_in_meanwhile_is_sent_to_the_setup(): void
    {
        $this->actingAs($this->createUser());

        $this->get('/account/password')->assertRedirect(TwoFactorPlugin::get()->twoFactorSetupUrl());
        $this->get(TwoFactorPlugin::get()->twoFactorSetupUrl())->assertOk();
    }

    public function test_a_user_with_two_factor_goes_on(): void
    {
        $user = $this->createUser();
        app(TwoFactorUser::class)->saveTwoFactorSecret($user, Guardian::getCurrentOrDefaultFortress(), TwoFactorMethod::Totp->value.':JBSWY3DPEHPK3PXP');
        $this->actingAs($user);
        Guardian::markPasswordConfirmed();

        $this->get('/account/password')->assertOk();
    }
}

<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\TwoFactor;

use Datalogix\Guardian\Actions\Login;
use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\GuardianPluginKit\Testing\Attributes\WithFortresses;
use Datalogix\GuardianTwoFactor\Actions\EnableTwoFactor;
use Datalogix\GuardianTwoFactor\Actions\PrepareTwoFactorSetup;
use Datalogix\GuardianTwoFactor\Enums\TwoFactorMethod;
use Datalogix\GuardianTwoFactor\Tests\TestCase;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Notification;
use Illuminate\Validation\ValidationException;

class PostAuthenticationFlowEdgeCasesTest extends TestCase
{
    protected function fortresses(): array
    {
        return [Fortress::make()->basic()->plugin(TwoFactorPlugin::make(method: TwoFactorMethod::Email, challengeResendMaxAttempts: 1))];
    }

    public function test_login_surfaces_a_friendly_error_when_the_challenge_start_is_rate_limited(): void
    {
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
        app(Login::class)(['login' => $user->email, 'password' => 'secret123']);

        TwoFactorPlugin::get()->clearTwoFactorChallenge();

        $this->expectException(ValidationException::class);

        try {
            app(Login::class)(['login' => $user->email, 'password' => 'secret123']);
        } catch (ValidationException $exception) {
            $this->assertArrayHasKey('login', $exception->errors());

            throw $exception;
        }
    }

    protected function requiringSetup(): array
    {
        return [Fortress::make()->basic()->plugin(TwoFactorPlugin::make(requireSetupOnLogin: true))];
    }

    #[WithFortresses('requiringSetup')]
    public function test_login_reports_a_friendly_error_when_the_stored_secret_is_unreadable(): void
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
}

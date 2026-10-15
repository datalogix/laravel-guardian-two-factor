<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\Actions;

use Datalogix\Guardian\Actions\ResetPassword;
use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TrustedDevices;
use Datalogix\GuardianTwoFactor\Tests\TestCase;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Support\Facades\Password;

class ResetPasswordActionTest extends TestCase
{
    protected function fortresses(): array
    {
        return [Fortress::make()->basic()->plugin(TwoFactorPlugin::make())];
    }

    public function test_the_devices_trusted_to_skip_the_two_factor_are_revoked(): void
    {
        $user = $this->createUser();
        app(TrustedDevices::class)->issue(Guardian::getCurrentOrDefaultFortress(), $user, 30);

        app(ResetPassword::class)([
            'token' => Password::broker()->createToken($user),
            'login' => $user->email,
            'password' => 'NewPassword123!',
            'password_confirmation' => 'NewPassword123!',
        ]);

        $this->assertCount(0, app(TrustedDevices::class)->list(Guardian::getCurrentOrDefaultFortress(), $user));
    }
}

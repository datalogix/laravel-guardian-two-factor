<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\Actions;

use Datalogix\Guardian\Actions\ResetPassword;
use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TrustedDevices;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Support\Facades\Password;

use function Orchestra\Testbench\Pest\defineEnvironment;

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [Fortress::make()->basic()->plugin(TwoFactorPlugin::make())]);
});

test('the devices trusted to skip the two-factor are revoked', function () {
    $user = $this->createUser();
    app(TrustedDevices::class)->issue(Guardian::getCurrentOrDefaultFortress(), $user, 30);

    app(ResetPassword::class)([
        'token' => Password::broker()->createToken($user),
        'identifier' => $user->email,
        'password' => 'NewPassword123!',
        'password_confirmation' => 'NewPassword123!',
    ]);

    expect(app(TrustedDevices::class)->list(Guardian::getCurrentOrDefaultFortress(), $user))->toHaveCount(0);
});

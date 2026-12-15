<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\TwoFactor;

use Datalogix\Guardian\Actions\Login;
use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\GuardianTwoFactor\Actions\EnableTwoFactor;
use Datalogix\GuardianTwoFactor\Actions\PrepareTwoFactorSetup;
use Datalogix\GuardianTwoFactor\Enums\TwoFactorMethod;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TwoFactorUser;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Notification;

use function Orchestra\Testbench\Pest\defineEnvironment;

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [Fortress::make()->basic()->plugin(TwoFactorPlugin::make(method: TwoFactorMethod::Email))]);
});

test('resend does nothing once the secret is no longer available', function () {
    Notification::fake();

    $user = $this->createUser(['password' => Hash::make('secret123')]);
    $this->actingAs($user);
    Guardian::markPasswordConfirmed();
    $setup = app(PrepareTwoFactorSetup::class)($user, TwoFactorMethod::Email);
    $code = $this->lastDeliveredCode();
    app(EnableTwoFactor::class)($user, ['code' => $code]);
    $this->app['auth']->guard()->logout();
    session()->flush();

    app(Login::class)(['identifier' => $user->email, 'password' => 'secret123']);

    // The challenge still says "email", but the secret is gone.
    app(TwoFactorUser::class)->saveTwoFactorSecret($user->fresh(), Guardian::getCurrentOrDefaultFortress(), null);

    Notification::fake();

    expect(TwoFactorPlugin::get()->resendPendingTwoFactorChallengeCode())->toBeFalse();
    Notification::assertNothingSent();
});

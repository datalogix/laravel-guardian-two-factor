<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\Framework\Inertia;

use Datalogix\Guardian\Actions\Login;
use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\GuardianTwoFactor\Actions\EnableTwoFactor;
use Datalogix\GuardianTwoFactor\Actions\PrepareTwoFactorSetup;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Support\Facades\Hash;
use PragmaRX\Google2FA\Google2FA;

use function Orchestra\Testbench\Pest\defineEnvironment;

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [Fortress::make()->inertia()->basic()->plugin(TwoFactorPlugin::make(rememberOnDevice: true, rememberForDays: 14))]);
});

function createUserWithPendingChallenge(): array
{
    $user = test()->createUser(['password' => Hash::make('secret123')]);

    test()->actingAs($user);
    Guardian::markPasswordConfirmed();
    $setup = app(PrepareTwoFactorSetup::class)($user);
    app(EnableTwoFactor::class)($user, ['code' => app(Google2FA::class)->getCurrentOtp($setup['secret'])]);
    app('auth')->guard()->logout();
    session()->flush();

    app(Login::class)(['identifier' => $user->email, 'password' => 'secret123']);

    return [$user->fresh(), $setup['secret']];
}

it('redirects to login without a pending challenge', function () {
    $this->inertiaGet('/two-factor/challenge')->assertRedirect(url('/login'));
});

it('renders with a pending challenge', function () {
    createUserWithPendingChallenge();

    $this->assertInertiaPage($this->inertiaGet('/two-factor/challenge'), 'Guardian/TwoFactorChallenge', [
        'method' => 'totp',
        'canRememberDevice' => true,
        'rememberDeviceDays' => 14,
        'endpoints.submit' => url('/two-factor/challenge'),
        'endpoints.resend' => url('/two-factor/challenge/resend'),
    ]);
});

test('submit authenticates with a valid code', function () {
    [$user, $secret] = createUserWithPendingChallenge();

    $this->inertiaPost('/two-factor/challenge', ['code' => $this->nextOtp($secret)])
        ->assertRedirect();

    $this->assertAuthenticatedAs($user);
});

test('submit rejects an invalid code', function () {
    createUserWithPendingChallenge();

    $this->inertiaPost('/two-factor/challenge', ['code' => '000000'])->assertSessionHasErrors();

    $this->assertGuest();
});

test('resend goes back to the page', function () {
    createUserWithPendingChallenge();

    $this->from('/two-factor/challenge')
        ->inertiaPost('/two-factor/challenge/resend')
        ->assertRedirect('/two-factor/challenge');
});

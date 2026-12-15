<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\Framework\Inertia;

use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\GuardianTwoFactor\Framework\Inertia\Controllers\TwoFactorChallengeController;
use Datalogix\GuardianTwoFactor\Framework\Inertia\Controllers\TwoFactorSetupController;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TwoFactorUser;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Hash;
use PragmaRX\Google2FA\Google2FA;

use function Orchestra\Testbench\Pest\defineEnvironment;

// Without the route middleware, so the controllers' own guards run.

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [Fortress::make()->inertia()->basic()->plugin(TwoFactorPlugin::make())]);
});

function controller(): TwoFactorSetupController
{
    return app(TwoFactorSetupController::class);
}

function loginUser()
{
    $user = test()->createUser(['password' => Hash::make('secret123')]);

    test()->actingAs($user);
    Guardian::markPasswordConfirmed();

    return $user;
}

function enableTwoFactorThroughThePages(): void
{
    test()->inertiaPost('/two-factor/setup/prepare');

    $secret = test()->inertiaGet('/two-factor/setup')->json('props.secret');

    test()->inertiaPost('/two-factor/setup/enable', ['code' => app(Google2FA::class)->getCurrentOtp($secret)]);
}

function letTheConfirmationGoStale(): void
{
    Guardian::markPasswordConfirmed(time() - 86400);
}

function assertSendsToThePasswordConfirmation($response): void
{
    $response->assertRedirect(url('/confirm-password'));

    test()->assertSame(url('/two-factor/setup'), session('url.intended'));
}

function assertRedirectsTo(string $url, mixed $response): void
{
    test()->assertInstanceOf(RedirectResponse::class, $response);
    test()->assertSame($url, $response->getTargetUrl());
}

test('the challenge sends a visitor without a pending challenge to the login', function () {
    $response = app(TwoFactorChallengeController::class)(Request::create('/two-factor/challenge'));

    assertRedirectsTo(url('/login'), $response);
});

test('the setup sends a guest to the login', function () {
    $response = controller()(Request::create('/two-factor/setup'));

    assertRedirectsTo(url('/login'), $response);
});

test('continuing sends a guest to the login', function () {
    $response = controller()->continueAfterSetup(Request::create('/two-factor/setup/continue', 'POST'));

    assertRedirectsTo(url('/login'), $response);
});

test('the actions leave everything as it is when there is nobody to act for', function () {
    $controller = controller();

    expect($controller->prepare(Request::create('/', 'POST')))->toBeInstanceOf(RedirectResponse::class);
    expect($controller->changePhone(Request::create('/', 'POST', ['phone' => '+15551234567'])))->toBeInstanceOf(RedirectResponse::class);
    expect($controller->enable(Request::create('/', 'POST', ['code' => '123456'])))->toBeInstanceOf(RedirectResponse::class);
    expect($controller->disable())->toBeInstanceOf(RedirectResponse::class);
    expect($controller->regenerateRecoveryCodes())->toBeInstanceOf(RedirectResponse::class);

    expect(TwoFactorPlugin::get()->getTwoFactorSetupSession())->toBeNull();
    $this->assertGuest();
});

test('enabling asks for the password again when the confirmation is stale', function () {
    $user = loginUser();
    $this->inertiaPost('/two-factor/setup/prepare');
    $secret = $this->inertiaGet('/two-factor/setup')->json('props.secret');

    letTheConfirmationGoStale();

    assertSendsToThePasswordConfirmation(
        $this->inertiaPost('/two-factor/setup/enable', ['code' => app(Google2FA::class)->getCurrentOtp($secret)])
    );
    expect(app(TwoFactorUser::class)->hasTwoFactorEnabled($user->fresh(), Guardian::getCurrentOrDefaultFortress()))->toBeFalse();
});

test('disabling asks for the password again when the confirmation is stale', function () {
    $user = loginUser();
    enableTwoFactorThroughThePages();

    letTheConfirmationGoStale();

    assertSendsToThePasswordConfirmation($this->inertiaDelete('/two-factor/setup'));
    expect(app(TwoFactorUser::class)->hasTwoFactorEnabled($user->fresh(), Guardian::getCurrentOrDefaultFortress()))->toBeTrue();
});

test('regenerating the recovery codes asks for the password again when the confirmation is stale', function () {
    loginUser();
    enableTwoFactorThroughThePages();

    letTheConfirmationGoStale();

    assertSendsToThePasswordConfirmation($this->inertiaPost('/two-factor/setup/recovery-codes'));
    expect(session(TwoFactorSetupController::RECOVERY_CODES_FLASH))->toBeNull();
});

<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\TwoFactor;

use Datalogix\Guardian\Actions\Login;
use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\GuardianTwoFactor\Actions\EnableTwoFactor;
use Datalogix\GuardianTwoFactor\Actions\PrepareTwoFactorSetup;
use Datalogix\GuardianTwoFactor\Http\Middleware\RedirectIfTwoFactorSetupRequired;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Hash;
use PragmaRX\Google2FA\Google2FA;
use Symfony\Component\HttpKernel\Exception\HttpException;

use function Orchestra\Testbench\Pest\defineEnvironment;

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [Fortress::make()->basic()->plugin(TwoFactorPlugin::make())]);
});

test('challenge page redirects to login without a pending challenge', function () {
    $response = $this->get('/two-factor/challenge');

    $response->assertRedirect();
    expect($response->headers->get('Location'))->toContain('/login');
});

test('challenge page is accessible with a pending challenge', function () {
    $user = $this->createUser(['password' => Hash::make('secret123')]);
    $this->actingAs($user);
    Guardian::markPasswordConfirmed();
    $setup = app(PrepareTwoFactorSetup::class)($user);
    $code = app(Google2FA::class)->getCurrentOtp($setup['secret']);
    app(EnableTwoFactor::class)($user, ['code' => $code]);
    $this->app['auth']->guard()->logout();
    session()->flush();

    app(Login::class)(['identifier' => $user->email, 'password' => 'secret123']);

    $response = $this->get('/two-factor/challenge');

    $response->assertOk();
});

test('setup page redirects to login for guests without a pending setup', function () {
    $response = $this->get('/two-factor/setup');

    $response->assertRedirect();
    expect($response->headers->get('Location'))->toContain('/login');
});

test('setup page is accessible to authenticated users', function () {
    $user = $this->createUser();
    $this->actingAs($user);

    $response = $this->get('/two-factor/setup');

    $response->assertOk();
});

test('a JSON request of a user required to set it up is refused', function () {
    TwoFactorPlugin::get()->configure(requireSetupOnLogin: true);
    $this->actingAs($this->createUser());
    $request = Request::create('/dashboard');
    $request->headers->set('Accept', 'application/json');

    try {
        (new RedirectIfTwoFactorSetupRequired)->handle($request, fn () => response('ok'));
        $this->fail('The request went through.');
    } catch (HttpException $exception) {
        expect($exception->getStatusCode())->toBe(403);
    }
});

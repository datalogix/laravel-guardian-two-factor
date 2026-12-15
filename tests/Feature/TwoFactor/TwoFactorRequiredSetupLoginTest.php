<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\TwoFactor;

use Datalogix\Guardian\Actions\Login;
use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\Guardian\Support\Flow\PostAuthenticationFlowResult;
use Datalogix\Guardian\Testing\Fixtures\Plugins\DashboardPlugin;
use Datalogix\GuardianTwoFactor\Enums\TwoFactorMethod;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TwoFactorUser;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;
use Illuminate\Validation\ValidationException;

use function Orchestra\Testbench\Pest\defineEnvironment;

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [Fortress::make()->basic()->plugin(TwoFactorPlugin::make(requireSetupOnLogin: true))->plugin(DashboardPlugin::make())]);
});

test('login requires two-factor setup when it has not been enabled yet', function () {
    $user = $this->createUser(['password' => Hash::make('secret123')]);

    $result = app(Login::class)(['identifier' => $user->email, 'password' => 'secret123']);

    expect($result)->toEqual(PostAuthenticationFlowResult::pending('two-factor-setup'));
    expect(Guardian::isAuthenticated())->toBeFalse();
    expect(TwoFactorPlugin::get()->hasPendingTwoFactorSetup())->toBeTrue();
});

test('login reports a friendly error when the stored secret cannot be decrypted', function () {
    $user = $this->createUser(['password' => Hash::make('secret123')]);
    DB::table('users')->where('id', $user->id)->update(['two_factor_secret' => 'not-encrypted-data']);

    $this->expectException(ValidationException::class);

    try {
        app(Login::class)(['identifier' => $user->email, 'password' => 'secret123']);
    } catch (ValidationException $exception) {
        expect($exception->errors()['identifier'][0])->toContain('could not be verified');

        throw $exception;
    }
});

test('a session that did not log in meanwhile is sent to the setup', function () {
    $this->actingAs($this->createUser());

    $this->get('/dashboard')->assertRedirect(TwoFactorPlugin::get()->getTwoFactorSetupUrl());
    $this->get(TwoFactorPlugin::get()->getTwoFactorSetupUrl())->assertOk();
});

test('a user with two-factor goes on', function () {
    $user = $this->createUser();
    app(TwoFactorUser::class)->saveTwoFactorSecret($user, Guardian::getCurrentOrDefaultFortress(), TwoFactorMethod::Totp->value.':JBSWY3DPEHPK3PXP');
    $this->actingAs($user);
    Guardian::markPasswordConfirmed();

    $this->get('/dashboard')->assertOk();
});

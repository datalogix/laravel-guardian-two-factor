<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature;

use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\Guardian\Support\Flow\LoginAttempt;
use Datalogix\Guardian\Support\Flow\PostAuthenticationFlow;
use Datalogix\GuardianTwoFactor\Tests\Concerns\AnswersEmailedCodes;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;

use function Orchestra\Testbench\Pest\defineEnvironment;

uses(AnswersEmailedCodes::class);

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [Fortress::make()->basic()->plugin(TwoFactorPlugin::make(requireSetupOnLogin: true))]);
});

test('a login that proved two factors skips the challenge', function () {
    $user = $this->userWithEmailTwoFactor();

    $result = app(PostAuthenticationFlow::class)->handle(new LoginAttempt($user, method: 'passkey', context: ['multi_factor' => true]));

    expect($result->isAuthenticated())->toBeTrue();
    $this->assertAuthenticatedAs($user);
});

test('a login that proved two factors skips a setup the fortress requires', function () {
    $user = $this->createUser();

    $result = app(PostAuthenticationFlow::class)->handle(new LoginAttempt($user, method: 'passkey', context: ['multi_factor' => true]));

    expect($result->isAuthenticated())->toBeTrue();
});

test('any other login still goes through them', function (array $context) {
    $withTwoFactor = $this->userWithEmailTwoFactor();
    $flow = app(PostAuthenticationFlow::class);

    expect($flow->handle(new LoginAttempt($withTwoFactor, context: $context))->isPending('two-factor-challenge'))->toBeTrue();

    Guardian::getCurrentOrDefaultFortress()->auth()->logout();

    expect($flow->handle(new LoginAttempt($this->createUser(), context: $context))->isPending('two-factor-setup'))->toBeTrue();
})->with([
    'without it' => [[]],
    'with something else than true' => [['multi_factor' => 'yes']],
]);

<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\Concerns;

use Datalogix\Guardian\Actions\Login;
use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\Guardian\Support\Flow\PostAuthenticationFlowResult;
use Datalogix\GuardianTwoFactor\Actions\EnableTwoFactor;
use Datalogix\GuardianTwoFactor\Actions\PrepareTwoFactorSetup;
use Datalogix\GuardianTwoFactor\Enums\TwoFactorMethod;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use PragmaRX\Google2FA\Google2FA;

use function Orchestra\Testbench\Pest\defineEnvironment;

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [Fortress::make()->basic()->plugin(TwoFactorPlugin::make())]);
});

function enableTwoFactorFor($user): void
{
    test()->actingAs($user);
    Guardian::markPasswordConfirmed();
    $setup = app(PrepareTwoFactorSetup::class)($user);
    $code = app(Google2FA::class)->getCurrentOtp($setup['secret']);
    app(EnableTwoFactor::class)($user, ['code' => $code]);
    app('auth')->guard()->logout();
    session()->flush();
}

test('requires challenge is false for a null user', function () {
    expect(TwoFactorPlugin::get()->requiresTwoFactorChallenge(null))->toBeFalse();
});

test('requires setup is false for a null user when required on login', function () {
    $fortress = Fortress::make()->basic()->plugin(TwoFactorPlugin::make(requireSetupOnLogin: true));
    Guardian::setCurrentFortress($fortress);

    expect(TwoFactorPlugin::get()->requiresTwoFactorSetup(null))->toBeFalse();
});

test('requires setup is false when the setup feature is disabled', function () {
    $fortress = Fortress::make()->basic()->plugin(TwoFactorPlugin::make(twoFactorSetup: false, requireSetupOnLogin: true));
    Guardian::setCurrentFortress($fortress);

    expect(TwoFactorPlugin::get()->requiresTwoFactorSetup($this->createUser()))->toBeFalse();
});

test('a policy not requiring two-factor still challenges a user who enabled it', function () {
    $user = $this->createUser();
    enableTwoFactorFor($user);

    $fortress = Fortress::make()->basic()->plugin(TwoFactorPlugin::make(requireWhen: fn ($user, $fortress, $isEnabled) => false));
    Guardian::setCurrentFortress($fortress);

    expect(TwoFactorPlugin::get()->requiresTwoFactorChallenge($user->fresh()))->toBeTrue();
});

test('a policy requiring two-factor sends a user without it to set it up', function () {
    $user = $this->createUser();

    $fortress = Fortress::make()->basic()->plugin(TwoFactorPlugin::make(requireWhen: fn ($user, $fortress, $isEnabled) => true));
    Guardian::setCurrentFortress($fortress);

    // There is no code to ask for yet, so a challenge could never be passed.
    expect(TwoFactorPlugin::get()->requiresTwoFactorChallenge($user))->toBeFalse();
    expect(TwoFactorPlugin::get()->requiresTwoFactorSetup($user))->toBeTrue();
});

test('a policy requiring two-factor challenges a user with it', function () {
    $user = $this->createUser();
    enableTwoFactorFor($user);

    $fortress = Fortress::make()->basic()->plugin(TwoFactorPlugin::make(requireWhen: fn ($user, $fortress, $isEnabled) => true));
    Guardian::setCurrentFortress($fortress);

    expect(TwoFactorPlugin::get()->requiresTwoFactorChallenge($user->fresh()))->toBeTrue();
    expect(TwoFactorPlugin::get()->requiresTwoFactorSetup($user->fresh()))->toBeFalse();
});

test('a policy leaving the decision does not require setup', function () {
    $fortress = Fortress::make()->basic()->plugin(TwoFactorPlugin::make(requireWhen: fn ($user, $fortress, $isEnabled) => null));
    Guardian::setCurrentFortress($fortress);

    expect(TwoFactorPlugin::get()->requiresTwoFactorSetup($this->createUser()))->toBeFalse();
});

test('a user required by policy logs in through the setup', function () {
    $user = $this->createUser(['password' => bcrypt('secret')]);

    $fortress = Fortress::make()->basic()->plugin(TwoFactorPlugin::make(requireWhen: fn ($user, $fortress, $isEnabled) => true));
    Guardian::setCurrentFortress($fortress);

    expect(app(Login::class)(['identifier' => $user->email, 'password' => 'secret']))->toEqual(PostAuthenticationFlowResult::pending('two-factor-setup'));
    expect(Guardian::isAuthenticated())->toBeFalse();
});

test('the grace period never skips the challenge of a user with two-factor', function () {
    $user = $this->createUser();
    enableTwoFactorFor($user);

    $fortress = Fortress::make()->basic()->plugin(TwoFactorPlugin::make(requireSetupOnLogin: true, gracePeriodDays: 7));
    Guardian::setCurrentFortress($fortress);

    expect(TwoFactorPlugin::get()->requiresTwoFactorChallenge($user->fresh()))->toBeTrue();
});

test('a new account logs in without the required setup during the grace period', function () {
    $user = $this->createUser();

    $fortress = Fortress::make()->basic()->plugin(TwoFactorPlugin::make(requireSetupOnLogin: true, gracePeriodDays: 7));
    Guardian::setCurrentFortress($fortress);

    expect(TwoFactorPlugin::get()->requiresTwoFactorSetup($user))->toBeFalse();

    $this->travel(8)->days();

    expect(TwoFactorPlugin::get()->requiresTwoFactorSetup($user))->toBeTrue();
});

test('the grace period applies to the setup a policy requires too', function () {
    $user = $this->createUser();

    $fortress = Fortress::make()->basic()->plugin(TwoFactorPlugin::make(requireWhen: fn () => true, gracePeriodDays: 7));
    Guardian::setCurrentFortress($fortress);

    expect(TwoFactorPlugin::get()->requiresTwoFactorSetup($user))->toBeFalse();
});

test('an account without a creation date has no grace period', function () {
    $user = $this->createUser();
    $user->setRawAttributes([...$user->getAttributes(), 'created_at' => null]);

    $fortress = Fortress::make()->basic()->plugin(TwoFactorPlugin::make(requireSetupOnLogin: true, gracePeriodDays: 7));
    Guardian::setCurrentFortress($fortress);

    expect(TwoFactorPlugin::get()->requiresTwoFactorSetup($user))->toBeTrue();
});

test('the setup method is the one of the setup of that user', function () {
    $user = $this->createUser();
    $other = $this->createUser();
    TwoFactorPlugin::get()->startTwoFactorSetup('a-secret-value', TwoFactorMethod::Email, $other);

    expect(TwoFactorPlugin::get()->getTwoFactorSetupMethod($other))->toBe(TwoFactorMethod::Email);
    expect(TwoFactorPlugin::get()->getTwoFactorSetupMethod($user))->toBe(TwoFactorPlugin::get()->getTwoFactorMethod());
});

test('requires challenge is false without its pages', function () {
    $fortress = Fortress::make()->basic()->plugin(TwoFactorPlugin::make(twoFactorChallenge: false, twoFactorSetup: false));
    Guardian::setCurrentFortress($fortress);

    expect(TwoFactorPlugin::get()->getFortress())->toBe($fortress);
    expect(TwoFactorPlugin::get()->requiresTwoFactorChallenge($this->createUser()))->toBeFalse();
});

test('a user without timestamps has no grace period', function () {
    $fortress = Fortress::make()->basic()->plugin(TwoFactorPlugin::make(requireSetupOnLogin: true, gracePeriodDays: 7));
    Guardian::setCurrentFortress($fortress);
    $user = $this->createUser();
    $user->timestamps = false;

    expect(TwoFactorPlugin::get()->requiresTwoFactorSetup($user))->toBeTrue();
});

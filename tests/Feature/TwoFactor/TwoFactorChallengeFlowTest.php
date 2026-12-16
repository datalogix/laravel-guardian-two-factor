<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\TwoFactor;

use Datalogix\Guardian\Actions\Login;
use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\Guardian\Support\Flow\PostAuthenticationFlow;
use Datalogix\Guardian\Support\Flow\PostAuthenticationFlowResult;
use Datalogix\Guardian\Testing\Fixtures\RecordingTimebox;
use Datalogix\GuardianTwoFactor\Actions\ConfirmTwoFactorChallenge;
use Datalogix\GuardianTwoFactor\Actions\EnableTwoFactor;
use Datalogix\GuardianTwoFactor\Actions\PrepareTwoFactorSetup;
use Datalogix\GuardianTwoFactor\Events\TwoFactorChallengeFailed;
use Datalogix\GuardianTwoFactor\Events\TwoFactorChallengeSucceeded;
use Datalogix\GuardianTwoFactor\Events\TwoFactorRecoveryCodeUsed;
use Datalogix\GuardianTwoFactor\Exceptions\TwoFactorChallengeException;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TwoFactorUser;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Timebox;
use PragmaRX\Google2FA\Google2FA;

use function Orchestra\Testbench\Pest\defineEnvironment;

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [Fortress::make()->basic()->plugin(TwoFactorPlugin::make())]);
});

function createUserWithTwoFactor(string $password = 'secret123'): array
{
    $user = test()->createUser(['password' => Hash::make($password)]);

    test()->actingAs($user);
    Guardian::markPasswordConfirmed();

    $setup = app(PrepareTwoFactorSetup::class)($user);
    $code = app(Google2FA::class)->getCurrentOtp($setup['secret']);
    $recoveryCodes = app(EnableTwoFactor::class)($user, ['code' => $code]);

    app('auth')->guard()->logout();
    session()->flush();

    return [$user->fresh(), $setup['secret'], $recoveryCodes];
}

test('login requires a two-factor challenge for enabled users', function () {
    [$user] = createUserWithTwoFactor();

    $result = app(Login::class)(['identifier' => $user->email, 'password' => 'secret123']);

    expect($result)->toEqual(PostAuthenticationFlowResult::pending('two-factor-challenge'));
    expect(Guardian::isAuthenticated())->toBeFalse();
    expect(TwoFactorPlugin::get()->hasPendingTwoFactorChallenge())->toBeTrue();
});

test('valid TOTP code completes the challenge', function () {
    Event::fake([TwoFactorChallengeSucceeded::class]);

    [$user, $secret] = createUserWithTwoFactor();
    app(Login::class)(['identifier' => $user->email, 'password' => 'secret123']);

    $code = $this->nextOtp($secret);
    $result = app(ConfirmTwoFactorChallenge::class)(['code' => $code]);

    expect($result)->toEqual(PostAuthenticationFlowResult::authenticated());
    expect(Guardian::isAuthenticated())->toBeTrue();
    expect(Guardian::user()->is($user))->toBeTrue();
    Event::assertDispatched(TwoFactorChallengeSucceeded::class);
});

test('a recovery code completes the challenge', function () {
    Event::fake([TwoFactorRecoveryCodeUsed::class]);

    [$user, , $recoveryCodes] = createUserWithTwoFactor();
    app(Login::class)(['identifier' => $user->email, 'password' => 'secret123']);

    $result = app(ConfirmTwoFactorChallenge::class)(['code' => $recoveryCodes[0]]);

    expect($result)->toEqual(PostAuthenticationFlowResult::authenticated());
    Event::assertDispatched(TwoFactorRecoveryCodeUsed::class);

    // Codes are hashed at rest, so the remaining count is checked.
    $remainingCount = app(TwoFactorUser::class)->getTwoFactorRecoveryCodesCount($user->fresh(), Guardian::getCurrentOrDefaultFortress());
    expect($remainingCount)->toBe(7);
});

test('a used recovery code cannot be reused', function () {
    [$user, , $recoveryCodes] = createUserWithTwoFactor();
    app(Login::class)(['identifier' => $user->email, 'password' => 'secret123']);
    app(ConfirmTwoFactorChallenge::class)(['code' => $recoveryCodes[0]]);

    app(Login::class)(['identifier' => $user->email, 'password' => 'secret123']);

    $this->expectException(TwoFactorChallengeException::class);
    $this->expectExceptionMessage(TwoFactorChallengeException::invalid()->getMessage());

    app(ConfirmTwoFactorChallenge::class)(['code' => $recoveryCodes[0]]);
});

test('a user blocked during the challenge cannot pass it', function () {
    [$user, , $recoveryCodes] = createUserWithTwoFactor();
    app(Login::class)(['identifier' => $user->email, 'password' => 'secret123']);
    $user->forceFill(['can_access' => false])->save();

    try {
        app(ConfirmTwoFactorChallenge::class)(['code' => $recoveryCodes[0]]);
        $this->fail('The blocked user passed the challenge.');
    } catch (TwoFactorChallengeException) {
        expect(Guardian::isAuthenticated())->toBeFalse();
        expect(TwoFactorPlugin::get()->hasPendingTwoFactorChallenge())->toBeFalse();
        expect(app(PostAuthenticationFlow::class)->findPendingLogin(Guardian::getCurrentOrDefaultFortress()))->toBeNull();
        expect(app(TwoFactorUser::class)->getTwoFactorRecoveryCodesCount($user->fresh(), Guardian::getCurrentOrDefaultFortress()))->toBe(8);
    }
});

test('the challenge page refuses a user blocked during the challenge', function () {
    [$user] = createUserWithTwoFactor();
    app(Login::class)(['identifier' => $user->email, 'password' => 'secret123']);
    $user->forceFill(['can_access' => false])->save();

    $this->get(TwoFactorPlugin::get()->getTwoFactorChallengeFeature()->getUrl())->assertForbidden();

    expect(TwoFactorPlugin::get()->hasPendingTwoFactorChallenge())->toBeFalse();
    expect(app(PostAuthenticationFlow::class)->findPendingLogin(Guardian::getCurrentOrDefaultFortress()))->toBeNull();
});

test('an invalid code fails the challenge', function () {
    Event::fake([TwoFactorChallengeFailed::class]);

    [$user] = createUserWithTwoFactor();
    app(Login::class)(['identifier' => $user->email, 'password' => 'secret123']);

    $this->expectException(TwoFactorChallengeException::class);
    $this->expectExceptionMessage(TwoFactorChallengeException::invalid()->getMessage());

    try {
        app(ConfirmTwoFactorChallenge::class)(['code' => '000000']);
    } finally {
        Event::assertDispatched(TwoFactorChallengeFailed::class);
    }
});

test('only a correct code answers before the timebox ends', function () {
    [$user, $secret] = createUserWithTwoFactor();
    app(Login::class)(['identifier' => $user->email, 'password' => 'secret123']);
    $this->app->instance(Timebox::class, $timebox = new RecordingTimebox);

    try {
        app(ConfirmTwoFactorChallenge::class)(['code' => '000000']);
    } catch (TwoFactorChallengeException) {
        // expected
    }

    app(ConfirmTwoFactorChallenge::class)(['code' => $this->nextOtp($secret)]);

    expect($timebox->earlyReturns)->toBe([false, true]);
});

test('confirming without a pending challenge throws', function () {
    $this->expectException(TwoFactorChallengeException::class);
    $this->expectExceptionMessage(TwoFactorChallengeException::notPending()->getMessage());

    app(ConfirmTwoFactorChallenge::class)(['code' => '123456']);
});

test('challenge is rate limited', function () {
    [$user] = createUserWithTwoFactor();
    $maxAttempts = TwoFactorPlugin::get()->getTwoFactorChallengeFeature()->getMaxAttempts();

    app(Login::class)(['identifier' => $user->email, 'password' => 'secret123']);

    for ($i = 0; $i < $maxAttempts; $i++) {
        try {
            app(ConfirmTwoFactorChallenge::class)(['code' => '000000']);
        } catch (TwoFactorChallengeException) {
            // expected until the limit is hit
        }
    }

    $this->expectException(TwoFactorChallengeException::class);

    try {
        app(ConfirmTwoFactorChallenge::class)(['code' => '000000']);
    } catch (TwoFactorChallengeException $exception) {
        expect($exception->errors()['code'][0])->toContain('seconds');

        throw $exception;
    }
});

/**
 * The code given from a new IP address every few attempts, as someone with many would, keeping under the limit per minute.
 */
function answerFromManyAddresses(string $code, int $times): void
{
    for ($i = 0; $i < $times; $i++) {
        request()->server->set('REMOTE_ADDR', '10.0.'.intdiv($i, 5 * 250).'.'.(intdiv($i, 5) % 250 + 1));

        try {
            app(ConfirmTwoFactorChallenge::class)(['code' => $code]);
        } catch (TwoFactorChallengeException) {
            // expected
        }
    }

    request()->server->set('REMOTE_ADDR', '192.168.0.1');
}

test('the limit per minute does not lock out the owner from another IP address', function () {
    [$user, $secret] = createUserWithTwoFactor();
    app(Login::class)(['identifier' => $user->email, 'password' => 'secret123']);
    request()->server->set('REMOTE_ADDR', '10.0.0.1');

    for ($i = 0; $i < TwoFactorPlugin::get()->getTwoFactorChallengeFeature()->getMaxAttempts(); $i++) {
        try {
            app(ConfirmTwoFactorChallenge::class)(['code' => '000000']);
        } catch (TwoFactorChallengeException) {
            // expected
        }
    }

    try {
        app(ConfirmTwoFactorChallenge::class)(['code' => $this->nextOtp($secret)]);
        $this->fail('A code was accepted past the limit per minute.');
    } catch (TwoFactorChallengeException $exception) {
        expect($exception->getMessage())->toContain('Too many login attempts');
    }

    request()->server->set('REMOTE_ADDR', '10.0.0.2');

    expect(app(ConfirmTwoFactorChallenge::class)(['code' => $this->nextOtp($secret)]))->toEqual(PostAuthenticationFlowResult::authenticated());
});

test('a recovery code passes once the wrong codes of the day are used up', function () {
    [$user, $secret, $recoveryCodes] = createUserWithTwoFactor();
    app(Login::class)(['identifier' => $user->email, 'password' => 'secret123']);

    answerFromManyAddresses('000000', ConfirmTwoFactorChallenge::DAILY_MAX_ATTEMPTS);

    try {
        app(ConfirmTwoFactorChallenge::class)(['code' => $this->nextOtp($secret)]);
        $this->fail('A code was accepted past the limit of the day.');
    } catch (TwoFactorChallengeException $exception) {
        expect($exception->getMessage())->toContain('Too many login attempts');
    }

    expect(app(ConfirmTwoFactorChallenge::class)(['code' => $recoveryCodes[0]]))->toEqual(PostAuthenticationFlowResult::authenticated());
});

test('guesses at a recovery code are limited per minute but not for the day', function () {
    [$user, $secret, $recoveryCodes] = createUserWithTwoFactor();
    app(Login::class)(['identifier' => $user->email, 'password' => 'secret123']);

    answerFromManyAddresses(str_repeat('ab', 12), ConfirmTwoFactorChallenge::DAILY_MAX_ATTEMPTS + 1);

    // The authenticator code still passes: guessing a recovery code used up nothing of the day.
    expect(app(ConfirmTwoFactorChallenge::class)(['code' => $this->nextOtp($secret)]))->toEqual(PostAuthenticationFlowResult::authenticated());

    app('auth')->guard()->logout();
    app(Login::class)(['identifier' => $user->email, 'password' => 'secret123']);
    request()->server->set('REMOTE_ADDR', '10.0.0.1');

    // The address that tried 5 already this minute.
    try {
        app(ConfirmTwoFactorChallenge::class)(['code' => $recoveryCodes[0]]);
        $this->fail('A recovery code was accepted past the limit per minute.');
    } catch (TwoFactorChallengeException $exception) {
        expect($exception->getMessage())->toContain('Too many login attempts');
    }
});

test('the challenge page redirects to login and clears state for a deleted user', function () {
    $user = $this->createUser(['password' => Hash::make('secret123')]);
    $this->actingAs($user);
    Guardian::markPasswordConfirmed();
    $setup = app(PrepareTwoFactorSetup::class)($user);
    $code = app(Google2FA::class)->getCurrentOtp($setup['secret']);
    app(EnableTwoFactor::class)($user, ['code' => $code]);
    $this->app['auth']->guard()->logout();
    session()->flush();

    app(Login::class)(['identifier' => $user->email, 'password' => 'secret123']);
    expect(TwoFactorPlugin::get()->hasPendingTwoFactorChallenge())->toBeTrue();

    $user->delete();

    $response = $this->get('/two-factor/challenge');

    $response->assertRedirect();
    expect($response->headers->get('Location'))->toContain('/login');
    expect(TwoFactorPlugin::get()->hasPendingTwoFactorChallenge())->toBeFalse();
});

test('confirming a challenge for a deleted user reports not pending', function () {
    Event::fake([TwoFactorChallengeFailed::class]);

    $user = $this->createUser(['password' => Hash::make('secret123')]);
    $this->actingAs($user);
    Guardian::markPasswordConfirmed();
    $setup = app(PrepareTwoFactorSetup::class)($user);
    $code = app(Google2FA::class)->getCurrentOtp($setup['secret']);
    app(EnableTwoFactor::class)($user, ['code' => $code]);
    $this->app['auth']->guard()->logout();
    session()->flush();

    app(Login::class)(['identifier' => $user->email, 'password' => 'secret123']);

    $user->delete();

    $this->expectException(TwoFactorChallengeException::class);
    $this->expectExceptionMessage(TwoFactorChallengeException::notPending()->getMessage());

    try {
        app(ConfirmTwoFactorChallenge::class)(['code' => $code]);
    } finally {
        expect(TwoFactorPlugin::get()->hasPendingTwoFactorChallenge())->toBeFalse();
        Event::assertDispatched(TwoFactorChallengeFailed::class);
    }
});

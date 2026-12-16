<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\TwoFactor;

use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\Guardian\Support\Flow\PostAuthenticationFlowResult;
use Datalogix\Guardian\Support\Session\SessionState;
use Datalogix\GuardianTwoFactor\Actions\ConfirmTwoFactorChallenge;
use Datalogix\GuardianTwoFactor\Actions\EnableTwoFactor;
use Datalogix\GuardianTwoFactor\Actions\PrepareTwoFactorSetup;
use Datalogix\GuardianTwoFactor\Enums\TwoFactorMethod;
use Datalogix\GuardianTwoFactor\Exceptions\TwoFactorChallengeException;
use Datalogix\GuardianTwoFactor\Exceptions\TwoFactorSetupException;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\DeliveredCodes;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TwoFactorUser;
use Datalogix\GuardianTwoFactor\Tests\Concerns\AnswersEmailedCodes;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Support\Facades\Notification;
use Illuminate\Validation\ValidationException;
use PragmaRX\Google2FA\Google2FA;

use function Orchestra\Testbench\Pest\defineEnvironment;

uses(AnswersEmailedCodes::class);

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [
        Fortress::make()->basic()->plugin(TwoFactorPlugin::make(method: TwoFactorMethod::Email)),
        Fortress::make()->admin()->plugin(TwoFactorPlugin::make(method: TwoFactorMethod::Email)),
    ]);
});

beforeEach(function () {
    Notification::fake();
});

function wrong(string $code): string
{
    return str_pad((string) (((int) $code + 1) % 1000000), 6, '0', STR_PAD_LEFT);
}

/**
 * The limit per minute is per IP address: changing it every few attempts keeps under it, as someone with many would.
 */
function fromAnotherAddressEvery5Attempts(int $attempt): void
{
    request()->server->set('REMOTE_ADDR', '10.0.'.intdiv($attempt, 5 * 250).'.'.(intdiv($attempt, 5) % 250 + 1));
}

test('the code that was sent logs the user in', function () {
    $code = $this->inAChallenge($this->userWithEmailTwoFactor());

    expect($this->answer($code))->toEqual(PostAuthenticationFlowResult::authenticated());
});

test('a code nobody was sent is refused', function () {
    $user = $this->userWithEmailTwoFactor();
    $this->inAChallenge($user);

    // What was accepted before: the code the secret gives 5 minutes from now.
    $secret = app(TwoFactorUser::class)->getTwoFactorSecret($user, Guardian::getCurrentOrDefaultFortress());
    $future = app(Google2FA::class)->oathTotp($secret, (int) floor((time() + 300) / 30));

    expect($this->answer($future))->toBeInstanceOf(TwoFactorChallengeException::class);
    expect(Guardian::isAuthenticated())->toBeFalse();
});

test('a code is thrown away after a few wrong guesses', function () {
    $code = $this->inAChallenge($this->userWithEmailTwoFactor());

    for ($i = 0; $i < DeliveredCodes::MAX_WRONG_ATTEMPTS; $i++) {
        expect($this->answer(wrong($code)))->toBeInstanceOf(TwoFactorChallengeException::class);
        $this->travel(61)->seconds(); // past the limit per minute
    }

    expect($this->answer($code))->toBeInstanceOf(TwoFactorChallengeException::class);
});

test('recovery codes are not counted as guesses of the code sent', function () {
    $code = $this->inAChallenge($this->userWithEmailTwoFactor());

    for ($i = 0; $i < DeliveredCodes::MAX_WRONG_ATTEMPTS; $i++) {
        expect($this->answer(str_repeat('ab', 12)))->toBeInstanceOf(TwoFactorChallengeException::class);
        $this->travel(61)->seconds(); // past the limit per minute
    }

    expect($this->answer($code))->toEqual(PostAuthenticationFlowResult::authenticated());
});

test('only the code sent last is accepted', function () {
    $first = $this->inAChallenge($this->userWithEmailTwoFactor());

    TwoFactorPlugin::get()->resendPendingTwoFactorChallengeCode();
    $second = $this->lastDeliveredCode();

    if ($first !== $second) {
        expect($this->answer($first))->toBeInstanceOf(TwoFactorChallengeException::class);
    }

    expect($this->answer($second))->toEqual(PostAuthenticationFlowResult::authenticated());
});

test('a code expires with the challenge', function () {
    $code = $this->inAChallenge($this->userWithEmailTwoFactor());

    $this->travel(TwoFactorPlugin::get()->getTwoFactorChallengeExpireSeconds() + 1)->seconds();

    expect($this->answer($code))->toBeInstanceOf(TwoFactorChallengeException::class);
});

test('a code can be used once', function () {
    $codes = app(DeliveredCodes::class);
    session()->put('step', ['started_at' => now()->timestamp]);
    $code = $codes->issue('step', 600);

    expect($codes->verify('step', $code, 600))->toBeTrue();
    expect($codes->verify('step', $code, 600))->toBeFalse();
});

test('the session keeps no code in the clear', function () {
    $code = $this->inAChallenge($this->userWithEmailTwoFactor());

    expect(json_encode(session()->all()))->not->toContain($code);
});

test('enabling by email takes the code that was sent only', function () {
    $user = $this->createUser();
    $this->actingAs($user);
    Guardian::markPasswordConfirmed();

    $setup = app(PrepareTwoFactorSetup::class)($user, TwoFactorMethod::Email);
    $computed = app(Google2FA::class)->getCurrentOtp($setup['secret']);

    if ($computed !== $this->lastDeliveredCode()) {
        try {
            app(EnableTwoFactor::class)($user, ['code' => $computed]);
            $this->fail('A code nobody was sent enabled two-factor authentication.');
        } catch (TwoFactorSetupException $exception) {
            expect($exception->getMessage())->toBe(TwoFactorSetupException::invalidCode()->getMessage());
        }
    }

    app(EnableTwoFactor::class)($user, ['code' => $this->lastDeliveredCode()]);

    expect(app(TwoFactorUser::class)->hasTwoFactorEnabled($user->fresh(), Guardian::getCurrentOrDefaultFortress()))->toBeTrue();
});

test('wrong codes are capped for the day whatever the IP address', function () {
    $user = $this->userWithEmailTwoFactor();
    $code = $this->inAChallenge($user);

    for ($i = 0; $i < ConfirmTwoFactorChallenge::DAILY_MAX_ATTEMPTS; $i++) {
        fromAnotherAddressEvery5Attempts($i);

        expect($this->answer(wrong($code)))->toBeInstanceOf(TwoFactorChallengeException::class);
    }

    request()->server->set('REMOTE_ADDR', '10.1.0.1');
    $answer = $this->answer($this->inAChallenge($user));

    expect($answer)->toBeInstanceOf(TwoFactorChallengeException::class);
    expect($answer->getMessage())->toContain('Too many login attempts');
});

test('the wrong codes of the day count in every fortress of the user', function () {
    $user = $this->userWithEmailTwoFactor();
    $code = $this->inAChallenge($user);

    for ($i = 0; $i < ConfirmTwoFactorChallenge::DAILY_MAX_ATTEMPTS; $i++) {
        fromAnotherAddressEvery5Attempts($i);
        $this->answer(wrong($code));
    }

    // The admin fortress reads the same secret: it gives no new guesses for the day.
    Guardian::setCurrentFortress(Guardian::getFortress('admin'));
    request()->server->set('REMOTE_ADDR', '10.1.0.1');
    $answer = $this->answer($this->inAChallenge($user));

    expect($answer)->toBeInstanceOf(TwoFactorChallengeException::class);
    expect($answer->getMessage())->toContain('Too many login attempts');
});

test('a success does not forgive the wrong codes of the day', function () {
    $user = $this->userWithEmailTwoFactor();
    $code = $this->inAChallenge($user);

    for ($i = 0; $i < ConfirmTwoFactorChallenge::DAILY_MAX_ATTEMPTS - 1; $i++) {
        fromAnotherAddressEvery5Attempts($i);
        $this->answer(wrong($code));
    }

    request()->server->set('REMOTE_ADDR', '10.1.0.1');
    expect($this->answer($this->inAChallenge($user)))->toEqual(PostAuthenticationFlowResult::authenticated());
    $this->app['auth']->guard()->logout();

    $code = $this->inAChallenge($user);

    // The last wrong code of the day: the success before it neither counted nor started the day over.
    expect($this->answer(wrong($code)))->toBeInstanceOf(TwoFactorChallengeException::class);

    // Past the limit on sending codes, which is not what this is about.
    $this->travel(301)->seconds();
    expect($this->answer($this->inAChallenge($user))->getMessage())->toContain('Too many login attempts');
});

test('the codes sent on logging in are capped for the day', function () {
    $user = $this->userWithEmailTwoFactor();

    for ($i = 0; $i < TwoFactorPlugin::DAILY_DELIVERIES; $i++) {
        $this->inAChallenge($user);
        $this->travel(301)->seconds();
    }

    try {
        TwoFactorPlugin::get()->startTwoFactorChallenge($user);
        $this->fail('One more code was sent.');
    } catch (TwoFactorChallengeException $exception) {
        expect($exception->getMessage())->toContain('Too many');
    }
});

test('the attempts of a user do not count against the user of another fortress with the same ID', function () {
    $user = $this->userWithEmailTwoFactor();
    $code = $this->inAChallenge($user);

    for ($i = 0; $i < TwoFactorPlugin::get()->getTwoFactorChallengeFeature()->getMaxAttempts(); $i++) {
        $this->answer(wrong($code));
    }

    expect($this->answer($code)->getMessage())->toContain('Too many login attempts');

    // The same ID in the admin fortress is someone else.
    Guardian::setCurrentFortress(Guardian::getFortress('admin'));
    $code = $this->inAChallenge($user);

    expect($this->answer($code))->toEqual(PostAuthenticationFlowResult::authenticated());
});

test('no code is sent once the challenge is gone', function () {
    $user = $this->userWithEmailTwoFactor();
    $this->inAChallenge($user);
    Notification::fake();

    // The challenge ends between the check for it and the code being issued.
    $this->app->instance(DeliveredCodes::class, new class(app(SessionState::class)) extends DeliveredCodes
    {
        public function issue(string $sessionKey, int|false|null $ttl): ?string
        {
            return null;
        }
    });

    expect(TwoFactorPlugin::get()->resendPendingTwoFactorChallengeCode())->toBeFalse();
    Notification::assertNothingSent();
});

test('guesses sent at the same time are held to the limit', function () {
    $codes = app(DeliveredCodes::class);
    session()->put('step', ['started_at' => now()->timestamp]);
    $code = $codes->issue('step', 600);
    $before = session('step');

    // Every guess reads the session as it was before the others wrote, like concurrent requests.
    foreach (range(1, 20) as $guess) {
        session()->put('step', $before);
        $codes->verify('step', wrong($code), 600);
    }

    session()->put('step', $before);
    expect($codes->verify('step', $code, 600))->toBeFalse();
});

test('the code sent twice at the same time is accepted once', function () {
    $codes = app(DeliveredCodes::class);
    session()->put('step', ['started_at' => now()->timestamp]);
    $code = $codes->issue('step', 600);
    $before = session('step');

    expect($codes->verify('step', $code, 600))->toBeTrue();

    // The second request read the session before the first one threw the code away.
    session()->put('step', $before);

    expect($codes->verify('step', $code, 600))->toBeFalse();
});

test('users sent the same digits each get their own code', function () {
    $codes = new class(app(SessionState::class)) extends DeliveredCodes
    {
        protected function generate(): string
        {
            return '123456';
        }
    };

    session()->put('first', ['started_at' => now()->timestamp]);
    session()->put('second', ['started_at' => now()->timestamp]);
    $codes->issue('first', 600);
    $codes->issue('second', 600);

    // Wrong guesses at the first code do not use up the second one.
    foreach (range(1, DeliveredCodes::MAX_WRONG_ATTEMPTS) as $guess) {
        $codes->verify('first', '654321', 600);
    }

    expect($codes->verify('second', '123456', 600))->toBeTrue();

    // Nor does using the second code use up the first one.
    $codes->issue('first', 600);

    expect($codes->verify('first', '123456', 600))->toBeTrue();
});

test('logging in once too often starts over', function () {
    $user = $this->userWithEmailTwoFactor();
    $code = null;

    foreach (range(1, 10) as $attempt) {
        try {
            $code = $this->inAChallenge($user);
        } catch (ValidationException $exception) {
            break;
        }
    }

    expect($exception->getMessage())->toContain('Too many');
    expect(TwoFactorPlugin::get()->hasPendingTwoFactorChallenge())->toBeFalse();
    expect($this->answer($code))->toBeInstanceOf(TwoFactorChallengeException::class);
});

test('asking again shares the limit of logging in', function () {
    $user = $this->userWithEmailTwoFactor();
    $sent = 0;

    foreach (range(1, 10) as $attempt) {
        try {
            $attempt === 1 ? $this->inAChallenge($user) : TwoFactorPlugin::get()->resendPendingTwoFactorChallengeCode();
            $sent++;
        } catch (TwoFactorChallengeException) {
            break;
        }
    }

    expect($sent)->toBe(3);
});

test('preparing the setup once too often keeps the code already sent', function () {
    $user = $this->createUser();
    $this->actingAs($user);
    Guardian::markPasswordConfirmed();
    $code = null;

    foreach (range(1, 10) as $attempt) {
        try {
            app(PrepareTwoFactorSetup::class)($user, TwoFactorMethod::Email);
            $code = $this->lastDeliveredCode();
        } catch (TwoFactorSetupException) {
            break;
        }
    }

    app(EnableTwoFactor::class)($user, ['code' => $code]);

    expect(app(TwoFactorUser::class)->hasTwoFactorEnabled($user->fresh(), Guardian::getCurrentOrDefaultFortress()))->toBeTrue();
});

test('preparing the setup again and again sends a limited number of codes', function () {
    $user = $this->createUser();
    $this->actingAs($user);
    Guardian::markPasswordConfirmed();
    Notification::fake();

    $sent = 0;

    foreach (range(1, 10) as $attempt) {
        try {
            app(PrepareTwoFactorSetup::class)($user, TwoFactorMethod::Email);
            $sent++;
        } catch (TwoFactorSetupException) {
            break;
        }
    }

    expect($sent)->toBe(3);
});

test('a challenge no log in waits on is refused', function () {
    $user = $this->userWithEmailTwoFactor();
    TwoFactorPlugin::get()->startTwoFactorChallenge($user);

    expect($this->answer($this->lastDeliveredCode()))->toBeInstanceOf(TwoFactorChallengeException::class);
    expect(TwoFactorPlugin::get()->hasPendingTwoFactorChallenge())->toBeFalse();
    expect(Guardian::isAuthenticated())->toBeFalse();
});

<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\TwoFactor;

use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\Guardian\Support\AuthenticationFlowResult;
use Datalogix\GuardianPluginKit\Support\SessionState;
use Datalogix\GuardianPluginKit\Testing\Attributes\WithFortresses;
use Datalogix\GuardianTwoFactor\Actions\ConfirmTwoFactorChallenge;
use Datalogix\GuardianTwoFactor\Actions\EnableTwoFactor;
use Datalogix\GuardianTwoFactor\Actions\PrepareTwoFactorSetup;
use Datalogix\GuardianTwoFactor\Enums\TwoFactorMethod;
use Datalogix\GuardianTwoFactor\Exceptions\TwoFactorChallengeException;
use Datalogix\GuardianTwoFactor\Exceptions\TwoFactorSetupException;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\DeliveredCodes;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TwoFactorUser;
use Datalogix\GuardianTwoFactor\Tests\TestCase;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Support\Facades\Notification;
use Illuminate\Validation\ValidationException;
use PragmaRX\Google2FA\Google2FA;

class DeliveredCodesTest extends TestCase
{
    protected function fortresses(): array
    {
        return [
            Fortress::make()->basic()->plugin(TwoFactorPlugin::make(method: TwoFactorMethod::Email)),
            Fortress::make()->admin()->plugin(TwoFactorPlugin::make(method: TwoFactorMethod::Email)),
        ];
    }

    protected function setUp(): void
    {
        parent::setUp();

        Notification::fake();
    }

    protected function userWithEmailTwoFactor()
    {
        $user = $this->createUser();
        $this->actingAs($user);
        Guardian::markPasswordConfirmed();

        app(PrepareTwoFactorSetup::class)($user, TwoFactorMethod::Email);
        app(EnableTwoFactor::class)($user, ['code' => $this->lastDeliveredCode()]);

        $this->app['auth']->guard()->logout();

        return $user->fresh();
    }

    protected function inAChallenge($user): string
    {
        TwoFactorPlugin::get()->startTwoFactorChallenge($user);

        return $this->lastDeliveredCode();
    }

    protected function answer(string $code): AuthenticationFlowResult|ValidationException
    {
        try {
            return app(ConfirmTwoFactorChallenge::class)(['code' => $code]);
        } catch (ValidationException $exception) {
            return $exception;
        }
    }

    protected function wrong(string $code): string
    {
        return str_pad((string) (((int) $code + 1) % 1000000), 6, '0', STR_PAD_LEFT);
    }

    public function test_the_code_that_was_sent_signs_the_user_in(): void
    {
        $code = $this->inAChallenge($this->userWithEmailTwoFactor());

        $this->assertEquals(AuthenticationFlowResult::authenticated(), $this->answer($code));
    }

    public function test_a_code_nobody_was_sent_is_refused(): void
    {
        $user = $this->userWithEmailTwoFactor();
        $this->inAChallenge($user);

        // What was accepted before: the code the secret gives 5 minutes from now.
        $secret = app(TwoFactorUser::class)->getTwoFactorSecret($user, Guardian::getCurrentOrDefaultFortress());
        $future = app(Google2FA::class)->oathTotp($secret, (int) floor((time() + 300) / 30));

        $this->assertInstanceOf(TwoFactorChallengeException::class, $this->answer($future));
        $this->assertFalse(Guardian::isAuthenticated());
    }

    public function test_a_code_is_thrown_away_after_a_few_wrong_guesses(): void
    {
        $code = $this->inAChallenge($this->userWithEmailTwoFactor());

        for ($i = 0; $i < DeliveredCodes::MAX_WRONG_ATTEMPTS; $i++) {
            $this->assertInstanceOf(TwoFactorChallengeException::class, $this->answer($this->wrong($code)));
            $this->travel(61)->seconds(); // past the limit per minute
        }

        $this->assertInstanceOf(TwoFactorChallengeException::class, $this->answer($code));
    }

    public function test_recovery_codes_are_not_counted_as_guesses_of_the_code_sent(): void
    {
        $code = $this->inAChallenge($this->userWithEmailTwoFactor());

        for ($i = 0; $i < DeliveredCodes::MAX_WRONG_ATTEMPTS; $i++) {
            $this->assertInstanceOf(TwoFactorChallengeException::class, $this->answer(str_repeat('ab', 12)));
            $this->travel(61)->seconds(); // past the limit per minute
        }

        $this->assertEquals(AuthenticationFlowResult::authenticated(), $this->answer($code));
    }

    public function test_only_the_code_sent_last_is_accepted(): void
    {
        $first = $this->inAChallenge($this->userWithEmailTwoFactor());

        TwoFactorPlugin::get()->resendPendingTwoFactorChallengeCode();
        $second = $this->lastDeliveredCode();

        if ($first !== $second) {
            $this->assertInstanceOf(TwoFactorChallengeException::class, $this->answer($first));
        }

        $this->assertEquals(AuthenticationFlowResult::authenticated(), $this->answer($second));
    }

    public function test_a_code_expires_with_the_challenge(): void
    {
        $code = $this->inAChallenge($this->userWithEmailTwoFactor());

        $this->travel(TwoFactorPlugin::get()->getTwoFactorChallengeExpireSeconds() + 1)->seconds();

        $this->assertInstanceOf(TwoFactorChallengeException::class, $this->answer($code));
    }

    public function test_a_code_can_be_used_once(): void
    {
        $codes = app(DeliveredCodes::class);
        session()->put('step', ['started_at' => now()->timestamp]);
        $code = $codes->issue('step', 600);

        $this->assertTrue($codes->verify('step', $code, 600));
        $this->assertFalse($codes->verify('step', $code, 600));
    }

    public function test_the_session_keeps_no_code_in_the_clear(): void
    {
        $code = $this->inAChallenge($this->userWithEmailTwoFactor());

        $this->assertStringNotContainsString($code, json_encode(session()->all()));
    }

    public function test_enabling_by_email_takes_the_code_that_was_sent_only(): void
    {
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
                $this->assertSame(TwoFactorSetupException::invalidCode()->getMessage(), $exception->getMessage());
            }
        }

        app(EnableTwoFactor::class)($user, ['code' => $this->lastDeliveredCode()]);

        $this->assertTrue(app(TwoFactorUser::class)->hasTwoFactorEnabled($user->fresh(), Guardian::getCurrentOrDefaultFortress()));
    }

    public function test_wrong_codes_are_capped_for_the_day_whatever_the_limit_per_minute(): void
    {
        $user = $this->userWithEmailTwoFactor();

        for ($i = 0; $i < ConfirmTwoFactorChallenge::DAILY_MAX_ATTEMPTS; $i++) {
            // A fresh code every few guesses, as someone with the password could ask for.
            $code = $i % DeliveredCodes::MAX_WRONG_ATTEMPTS === 0 ? $this->inAChallenge($user) : $code;

            $this->assertInstanceOf(TwoFactorChallengeException::class, $this->answer($this->wrong($code)));
            $this->travel(61)->seconds();
        }

        $code = $this->inAChallenge($user);
        $answer = $this->answer($code);

        $this->assertInstanceOf(TwoFactorChallengeException::class, $answer);
        $this->assertStringContainsString('Too many login attempts', $answer->getMessage());
    }

    public function test_a_success_does_not_forgive_the_wrong_codes_of_the_day(): void
    {
        $user = $this->userWithEmailTwoFactor();

        for ($i = 0; $i < ConfirmTwoFactorChallenge::DAILY_MAX_ATTEMPTS - 1; $i++) {
            $code = $i % DeliveredCodes::MAX_WRONG_ATTEMPTS === 0 ? $this->inAChallenge($user) : $code;
            $this->answer($this->wrong($code));
            $this->travel(61)->seconds();
        }

        $this->assertEquals(AuthenticationFlowResult::authenticated(), $this->answer($this->inAChallenge($user)));
        $this->app['auth']->guard()->logout();

        // Past the limit on sending codes, which is not what this is about.
        $this->travel(301)->seconds();
        $code = $this->inAChallenge($user);

        // The last wrong code of the day: the success before it neither counted nor started the day over.
        $this->assertInstanceOf(TwoFactorChallengeException::class, $this->answer($this->wrong($code)));
        $this->travel(61)->seconds();
        $this->assertStringContainsString('Too many login attempts', $this->answer($this->inAChallenge($user))->getMessage());
    }

    protected function withoutTheSendingLimits(): array
    {
        return [Fortress::make()->basic()->plugin(TwoFactorPlugin::make(method: TwoFactorMethod::Email, challengeResendMaxAttempts: false))];
    }

    #[WithFortresses('withoutTheSendingLimits')]
    public function test_successes_do_not_count_against_the_day(): void
    {
        $user = $this->userWithEmailTwoFactor();

        for ($i = 0; $i <= ConfirmTwoFactorChallenge::DAILY_MAX_ATTEMPTS; $i++) {
            $this->assertEquals(AuthenticationFlowResult::authenticated(), $this->answer($this->inAChallenge($user)));
            $this->app['auth']->guard()->logout();
            $this->travel(301)->seconds();
        }
    }

    public function test_the_codes_sent_on_signing_in_are_capped_for_the_day(): void
    {
        $user = $this->userWithEmailTwoFactor();

        for ($i = 0; $i < TwoFactorPlugin::DAILY_DELIVERIES; $i++) {
            $this->inAChallenge($user);
            $this->travel(301)->seconds();
        }

        try {
            TwoFactorPlugin::get()->startTwoFactorChallenge($user);
            $this->fail('One more code was sent.');
        } catch (TwoFactorChallengeException $exception) {
            $this->assertStringContainsString('Too many', $exception->getMessage());
        }
    }

    public function test_the_attempts_of_a_user_do_not_count_against_the_user_of_another_fortress_with_the_same_id(): void
    {
        $user = $this->userWithEmailTwoFactor();
        $code = $this->inAChallenge($user);

        for ($i = 0; $i < TwoFactorPlugin::get()->getTwoFactorChallengeFeature()->getMaxAttempts(); $i++) {
            $this->answer($this->wrong($code));
        }

        $this->assertStringContainsString('Too many login attempts', $this->answer($code)->getMessage());

        // The same ID in the admin fortress is someone else.
        Guardian::setCurrentFortress(Guardian::getFortress('admin'));
        $code = $this->inAChallenge($user);

        $this->assertEquals(AuthenticationFlowResult::authenticated(), $this->answer($code));
    }

    public function test_no_code_is_sent_once_the_challenge_is_gone(): void
    {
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

        $this->assertFalse(TwoFactorPlugin::get()->resendPendingTwoFactorChallengeCode());
        Notification::assertNothingSent();
    }

    public function test_guesses_sent_at_the_same_time_are_held_to_the_limit(): void
    {
        $codes = app(DeliveredCodes::class);
        session()->put('step', ['started_at' => now()->timestamp]);
        $code = $codes->issue('step', 600);
        $before = session('step');

        // Every guess reads the session as it was before the others wrote, like concurrent requests.
        foreach (range(1, 20) as $guess) {
            session()->put('step', $before);
            $codes->verify('step', $this->wrong($code), 600);
        }

        session()->put('step', $before);
        $this->assertFalse($codes->verify('step', $code, 600));
    }

    public function test_the_code_sent_twice_at_the_same_time_is_accepted_once(): void
    {
        $codes = app(DeliveredCodes::class);
        session()->put('step', ['started_at' => now()->timestamp]);
        $code = $codes->issue('step', 600);
        $before = session('step');

        $this->assertTrue($codes->verify('step', $code, 600));

        // The second request read the session before the first one threw the code away.
        session()->put('step', $before);

        $this->assertFalse($codes->verify('step', $code, 600));
    }

    public function test_users_sent_the_same_digits_each_get_their_own_code(): void
    {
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

        $this->assertTrue($codes->verify('second', '123456', 600));

        // Nor does using the second code use up the first one.
        $codes->issue('first', 600);

        $this->assertTrue($codes->verify('first', '123456', 600));
    }

    public function test_signing_in_once_too_often_keeps_the_code_already_sent(): void
    {
        $user = $this->userWithEmailTwoFactor();
        $code = null;

        foreach (range(1, 10) as $attempt) {
            try {
                $code = $this->inAChallenge($user);
            } catch (TwoFactorChallengeException) {
                break;
            }
        }

        $this->assertEquals(AuthenticationFlowResult::authenticated(), $this->answer($code));
    }

    public function test_asking_again_shares_the_limit_of_signing_in(): void
    {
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

        $this->assertSame(3, $sent);
    }

    public function test_preparing_the_setup_once_too_often_keeps_the_code_already_sent(): void
    {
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

        $this->assertTrue(app(TwoFactorUser::class)->hasTwoFactorEnabled($user->fresh(), Guardian::getCurrentOrDefaultFortress()));
    }

    public function test_preparing_the_setup_again_and_again_sends_a_limited_number_of_codes(): void
    {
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

        $this->assertSame(3, $sent);
    }
}

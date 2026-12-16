<?php

namespace Datalogix\GuardianTwoFactor\Actions;

use Datalogix\Guardian\Actions\Concerns\HasRateLimiter;
use Datalogix\Guardian\Enums\AccountEvent;
use Datalogix\Guardian\Exceptions\AuthenticationStepNotPendingException;
use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\Guardian\Support\Flow\PostAuthenticationFlow;
use Datalogix\Guardian\Support\Flow\PostAuthenticationFlowResult;
use Datalogix\GuardianTwoFactor\Enums\TwoFactorAccountEvent;
use Datalogix\GuardianTwoFactor\Events\TwoFactorChallengeFailed;
use Datalogix\GuardianTwoFactor\Events\TwoFactorChallengeSucceeded;
use Datalogix\GuardianTwoFactor\Events\TwoFactorRecoveryCodeUsed;
use Datalogix\GuardianTwoFactor\Exceptions\TwoFactorChallengeException;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TwoFactorChallengeVerificationResult;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TwoFactorChallengeVerifier;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TwoFactorUser;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Timebox;

class ConfirmTwoFactorChallenge
{
    public const DAILY_MAX_ATTEMPTS = 20;

    use HasRateLimiter;

    public function __construct(
        protected TwoFactorChallengeVerifier $challengeVerifier,
        protected PostAuthenticationFlow $postAuthenticationFlow,
    ) {}

    /**
     * @param  array<string, mixed>  $data
     */
    public function __invoke(array $data = []): PostAuthenticationFlowResult
    {
        $challenge = TwoFactorPlugin::get()->getTwoFactorChallengeSession();

        if (! $challenge) {
            throw TwoFactorChallengeException::notPending();
        }

        $fortress = Guardian::getCurrentOrDefaultFortress();
        $userKey = (string) ($challenge['user_id'] ?? null);
        $code = (string) ($data['code'] ?? '');
        // Per IP as well: whoever knows the password, trying from elsewhere, does not lock the owner out for the minute.
        $throttleKey = $this->throttleKey($userKey);
        $maxAttempts = TwoFactorPlugin::get()->getTwoFactorChallengeFeature()->getMaxAttempts();
        // The day caps the guesses at a 6-digit code whatever the IP, as each address gets a minute of its own: high
        // enough not to lock the owner out easily, low enough that guessing stays hopeless (a 1 in ~3,300 chance a day
        // for an authenticator code). A recovery code can't be guessed, so it isn't capped: the owner still gets in
        // once someone used up the day.
        $dailyMaxAttempts = $this->shouldThrottle($maxAttempts) && $this->couldBeAOneTimeCode($code) ? static::DAILY_MAX_ATTEMPTS : false;

        $onLockout = function (int $seconds, bool $started): void {
            $user = TwoFactorPlugin::get()->getPendingTwoFactorChallengeUser();

            if ($started && $user instanceof Model) {
                Guardian::recordAccountEvent($user, AccountEvent::LockedOut);
            }

            event(new TwoFactorChallengeFailed(
                Guardian::getCurrentOrDefaultFortress(),
                $user instanceof Model ? $user : null,
                'rate-limited',
            ));

            throw TwoFactorChallengeException::rateLimited($seconds);
        };

        $this->reserveAttempt($throttleKey, $maxAttempts, $onLockout);

        $user = TwoFactorPlugin::get()->getPendingTwoFactorChallengeUser();

        if (! $user instanceof Model) {
            TwoFactorPlugin::get()->clearTwoFactorChallenge();
            event(new TwoFactorChallengeFailed(Guardian::getCurrentOrDefaultFortress(), null, 'not-pending'));

            throw TwoFactorChallengeException::notPending();
        }

        $dailyThrottleKey = $this->dailyThrottleKey($user);
        $this->reserveAttempt($dailyThrottleKey, $dailyMaxAttempts, $onLockout, 86400);

        // Blocked since the first step: passing the second must not log them in. The whole login is forgotten, as
        // `PostAuthenticationFlow::complete()` does, so the user starts over.
        if (Guardian::cannotAccess($user)) {
            $this->postAuthenticationFlow->abandon($fortress);

            throw TwoFactorChallengeException::notPending();
        }

        $verification = $this->timeboxedVerify($user, $fortress, $code);
        $usedRecoveryCode = $verification->usedRecoveryCode();

        if (! $verification->isValid()) {
            event(new TwoFactorChallengeFailed($fortress, $user, 'invalid-code'));
            $fortress->recordAccountEvent($user, TwoFactorAccountEvent::TwoFactorChallengeFailed);
            TwoFactorPlugin::for($fortress)->recordFailure($user);

            throw TwoFactorChallengeException::invalid();
        }

        if ($usedRecoveryCode) {
            event(new TwoFactorRecoveryCodeUsed($fortress, $user));
            // Consumed under a lock on a fresh copy, so this one still holds the used code.
            $fortress->recordAccountEvent($user, TwoFactorAccountEvent::TwoFactorRecoveryCodeUsed, [
                'count' => app(TwoFactorUser::class)->getTwoFactorRecoveryCodesCount($user->fresh() ?? $user, $fortress),
            ]);
        }

        $this->clearAttempts($throttleKey, $maxAttempts);

        // The day counts the wrong codes alone: cleared by each login of the owner, it would give
        // whoever knows the password as many guesses again every time.
        if ($this->shouldThrottle($dailyMaxAttempts)) {
            $this->rateLimiter()->decrement($dailyThrottleKey, 86400);
        }

        if ((bool) ($data['remember_device'] ?? false)) {
            TwoFactorPlugin::get()->rememberTwoFactorOnCurrentDevice($user);
        }

        try {
            $result = $this->postAuthenticationFlow->complete(
                'two-factor-challenge',
                $user,
                ['two_factor' => $usedRecoveryCode ? 'recovery_code' : TwoFactorPlugin::get()->getPendingTwoFactorChallengeMethod()->value],
            );
        } catch (AuthenticationStepNotPendingException) {
            // The login expired or was replaced meanwhile: it starts over.
            TwoFactorPlugin::get()->clearTwoFactorChallenge();

            throw TwoFactorChallengeException::notPending();
        }

        event(new TwoFactorChallengeSucceeded($fortress, $user, $usedRecoveryCode));

        return $result;
    }

    /**
     * @return array<string, list<string>>
     */
    public static function rules(): array
    {
        return [
            'code' => ['required', 'string', 'max:64'],
            'remember_device' => ['nullable', 'boolean'],
        ];
    }

    /**
     * Whether the code has the shape of an authenticator code or of one sent by e-mail or SMS, which the day caps;
     * anything else can only pass as a recovery code.
     */
    protected function couldBeAOneTimeCode(string $code): bool
    {
        return preg_match('/^\d{6}$/', (string) preg_replace('/\s+/', '', $code)) === 1;
    }

    /**
     * Per user, whatever the fortress: the fortresses of one user model read the same secret and recovery codes, so
     * one cap per fortress would give as many guesses a day as there are fortresses.
     */
    protected function dailyThrottleKey(Model $user): string
    {
        return sha1(implode('|', [static::class, 'daily', $user->getMorphClass(), $this->userKey($user)]));
    }

    protected function timeboxedVerify(Model $user, Fortress $fortress, string $code): TwoFactorChallengeVerificationResult
    {
        return app(Timebox::class)->call(function ($timebox) use ($user, $fortress, $code): TwoFactorChallengeVerificationResult {
            $result = $this->challengeVerifier->verify($user, $fortress, $code);

            // Only a valid code returns early, so timing does not reveal a wrong one.
            if ($result->isValid()) {
                $timebox->returnEarly();
            }

            return $result;
        }, config('auth.timebox_duration', 200000));
    }
}

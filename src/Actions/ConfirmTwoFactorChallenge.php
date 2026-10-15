<?php

namespace Datalogix\GuardianTwoFactor\Actions;

use Datalogix\Guardian\Actions\Concerns\HasRateLimiter;
use Datalogix\Guardian\Actions\Contracts\HasValidationRules;
use Datalogix\Guardian\Enums\AccountEvent;
use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\Guardian\Support\AuthenticationFlowResult;
use Datalogix\Guardian\Support\PostAuthenticationFlow;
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

class ConfirmTwoFactorChallenge implements HasValidationRules
{
    public const DAILY_MAX_ATTEMPTS = 20;

    use HasRateLimiter;

    public function __construct(
        protected TwoFactorChallengeVerifier $challengeVerifier,
        protected PostAuthenticationFlow $postAuthenticationFlow,
    ) {}

    public function __invoke(array $data = []): AuthenticationFlowResult
    {
        $challenge = TwoFactorPlugin::get()->getTwoFactorChallengeSession();

        if (! $challenge) {
            throw TwoFactorChallengeException::notPending();
        }

        $fortress = Guardian::getCurrentOrDefaultFortress();
        $userKey = (string) ($challenge['user_id'] ?? null);
        $throttleKey = $this->throttleKey($userKey, includeIp: false);
        $dailyThrottleKey = $this->throttleKey('daily|'.$userKey, includeIp: false);
        $maxAttempts = TwoFactorPlugin::get()->getTwoFactorChallengeFeature()->getMaxAttempts();
        $dailyMaxAttempts = $this->shouldThrottle($maxAttempts) ? static::DAILY_MAX_ATTEMPTS : false;

        $onLockout = function (int $seconds, bool $started) {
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
        $this->reserveAttempt($dailyThrottleKey, $dailyMaxAttempts, $onLockout, 86400);

        $user = TwoFactorPlugin::get()->getPendingTwoFactorChallengeUser();

        if (! $user instanceof Model) {
            TwoFactorPlugin::get()->clearTwoFactorChallenge();
            event(new TwoFactorChallengeFailed(Guardian::getCurrentOrDefaultFortress(), null, 'not-pending'));

            throw TwoFactorChallengeException::notPending();
        }

        // Blocked since the first step: passing the second must not sign them in.
        if (Guardian::cannotAccess($user)) {
            TwoFactorPlugin::get()->clearTwoFactorChallenge();

            throw TwoFactorChallengeException::notPending();
        }

        $code = (string) ($data['code'] ?? '');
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
            $fortress->recordAccountEvent($user, TwoFactorAccountEvent::RecoveryCodeUsed, [
                'count' => app(TwoFactorUser::class)->getTwoFactorRecoveryCodesCount($user->fresh() ?? $user, $fortress),
            ]);
        }

        $this->clearRateLimiterIfThrottled($throttleKey, $maxAttempts);

        // The day counts the wrong codes alone: cleared by each sign-in of the owner, it would give
        // whoever knows the password as many guesses again every time.
        if ($this->shouldThrottle($dailyMaxAttempts)) {
            $this->rateLimiter()->decrement($dailyThrottleKey, 86400);
        }

        if ((bool) ($data['remember_device'] ?? false)) {
            TwoFactorPlugin::get()->rememberTwoFactorOnCurrentDevice($user);
        }

        $this->postAuthenticationFlow->finalize(
            $user,
            TwoFactorPlugin::get()->getTwoFactorChallengeRemember(),
            ['two_factor' => $usedRecoveryCode ? 'recovery_code' : TwoFactorPlugin::get()->getPendingTwoFactorChallengeMethod()->value],
        );

        event(new TwoFactorChallengeSucceeded($fortress, $user, $usedRecoveryCode));

        return AuthenticationFlowResult::authenticated();
    }

    public static function rules(): array
    {
        return [
            'code' => ['required', 'string', 'max:64'],
            'remember_device' => ['nullable', 'boolean'],
        ];
    }

    protected function timeboxedVerify(Model $user, Fortress $fortress, string $code): TwoFactorChallengeVerificationResult
    {
        return app(Timebox::class)->call(function ($timebox) use ($user, $fortress, $code) {
            $result = $this->challengeVerifier->verify($user, $fortress, $code);

            // Only a valid code returns early, so timing does not reveal a wrong one.
            if ($result->isValid()) {
                $timebox->returnEarly();
            }

            return $result;
        }, config('auth.timebox_duration', 200000));
    }
}

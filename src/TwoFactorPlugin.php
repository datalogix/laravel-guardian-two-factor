<?php

namespace Datalogix\GuardianTwoFactor;

use BackedEnum;
use Carbon\CarbonInterface;
use Closure;
use Datalogix\Guardian\AbstractPlugin;
use Datalogix\Guardian\Actions\Concerns\HasRateLimiter;
use Datalogix\Guardian\Enums\Framework;
use Datalogix\Guardian\Exceptions\AuthenticationStepNotPendingException;
use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\Guardian\Support\Database\UserAttributes;
use Datalogix\Guardian\Support\Flow\PostAuthenticationFlow;
use Datalogix\Guardian\Support\Flow\PostAuthenticationFlowResult;
use Datalogix\GuardianTwoFactor\Enums\TwoFactorAccountEvent;
use Datalogix\GuardianTwoFactor\Enums\TwoFactorMethod;
use Datalogix\GuardianTwoFactor\Exceptions\TwoFactorChallengeException;
use Datalogix\GuardianTwoFactor\Exceptions\TwoFactorConfigurationException;
use Datalogix\GuardianTwoFactor\Features\TwoFactorChallengeFeature;
use Datalogix\GuardianTwoFactor\Features\TwoFactorSetupFeature;
use Datalogix\GuardianTwoFactor\Framework\Inertia\Controllers\TwoFactorChallengeController;
use Datalogix\GuardianTwoFactor\Framework\Inertia\Controllers\TwoFactorSetupController;
use Datalogix\GuardianTwoFactor\Framework\Livewire\Pages\TwoFactorChallenge;
use Datalogix\GuardianTwoFactor\Framework\Livewire\Pages\TwoFactorSetup;
use Datalogix\GuardianTwoFactor\Http\Middleware\RedirectIfTwoFactorSetupRequired;
use Datalogix\GuardianTwoFactor\Support\Prunables\TrustedDevicesPrunable;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\DeliveredCodes;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TwoFactorChallengeStep;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TwoFactorDeliveryManager;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TwoFactorSessionFingerprint;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TwoFactorSessionManager;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TwoFactorSetupStep;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TwoFactorTrustedDeviceManager;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TwoFactorUser;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Eloquent\Model;

/**
 * Two-factor authentication for a fortress: one instance each, made with `TwoFactorPlugin::make(...)`.
 */
class TwoFactorPlugin extends AbstractPlugin
{
    use HasRateLimiter;

    /**
     * Codes sent by e-mail or SMS per account and day, on logging in and on setting it up apart: off with
     * `twoFactorChallengeResendMaxAttempts: false` or `twoFactorSetupResendMaxAttempts: false`.
     */
    public const DAILY_DELIVERIES = 10;

    public const FAILURES_DECAY_SECONDS = 3600;

    protected int|false $twoFactorChallengeExpireSeconds = 600;

    protected int|false $twoFactorSetupExpireSeconds = 600;

    protected int|false $twoFactorChallengeResendMaxAttempts = 3;

    protected int $twoFactorChallengeResendDecaySeconds = 300;

    protected int|false $twoFactorSetupResendMaxAttempts = 3;

    protected int $twoFactorSetupResendDecaySeconds = 300;

    protected bool $twoFactorRememberOnDevice = false;

    protected int $twoFactorRememberForDays = 30;

    protected ?Closure $twoFactorRequirementPolicy = null;

    protected ?int $twoFactorGracePeriodDays = null;

    protected bool $twoFactorRequireSetupOnLogin = false;

    protected TwoFactorMethod $twoFactorMethod = TwoFactorMethod::Totp;

    protected ?Closure $twoFactorSendEmailCodeUsing = null;

    protected ?Closure $twoFactorSendSmsCodeUsing = null;

    protected ?Closure $twoFactorResolveSmsRecipientUsing = null;

    protected ?string $twoFactorPhoneCountryCode = null;

    protected int|false $failuresAlertThreshold = 5;

    public function getId(): string
    {
        return 'two-factor';
    }

    protected function setUp(Fortress $fortress): void
    {
        // Before the fortress is registered with its front-end, which looks its pages up.
        Guardian::registerPages(Framework::Livewire, [
            'two-factor-setup' => TwoFactorSetup::class,
            'two-factor-challenge' => TwoFactorChallenge::class,
        ]);
        Guardian::registerPages(Framework::Inertia, [
            'two-factor-setup' => TwoFactorSetupController::class,
            'two-factor-challenge' => TwoFactorChallengeController::class,
        ]);

        $fortress->features([TwoFactorSetupFeature::class, TwoFactorChallengeFeature::class]);

        $this->getTwoFactorChallengeFeature()->configure();
        $this->getTwoFactorSetupFeature()->configure();

        $migrations = dirname(__DIR__).'/database/migrations/';

        $fortress
            ->authenticationStep('two-factor-challenge', TwoFactorChallengeStep::class)
            ->authenticationStep('two-factor-setup', TwoFactorSetupStep::class)
            ->sessionCheck('two-factor', TwoFactorSessionFingerprint::class, fn (): bool => $this->isEnabled())
            // Its check logs out only the sessions from before a change of the secret, not those of a user logged out
            // everywhere: alone, it must not hide the warning of the core that nothing does.
            ->logoutWarning('two-factor', fn (Fortress $fortress): ?string => array_keys($fortress->getSessionChecks()) === ['two-factor']
                ? 'Nothing logs the open sessions out on their next request: they last until they expire.'
                : null)
            ->authenticatedRequirement(
                'two-factor-setup',
                fn (?Authenticatable $user): bool => $this->hasPendingTwoFactorSetup()
                    || ($user instanceof Model && $this->requiresTwoFactorSetup($user)),
                fn (): ?string => $this->getTwoFactorSetupUrl(),
                before: 'email-verification',
            )
            ->authenticatedMiddleware('two-factor-setup', fn (): ?string => $this->getTwoFactorSetupMiddleware())
            ->authenticatedPage('two-factor-setup', 'Two-factor authentication', order: 30)
            ->sendsEmailsWhen('two-factor', fn (): bool => $this->isEnabled() && $this->getTwoFactorMethod() === TwoFactorMethod::Email)
            ->migration($migrations.'2026_01_01_001200_add_two_factor_columns_to_users_table.php', fn (): bool => $this->isEnabled())
            ->migration(
                $migrations.'2026_01_01_001201_create_two_factor_trusted_devices_table.php',
                fn (): bool => $this->isEnabled() && $this->shouldRememberTwoFactorOnDevice(),
            )
            ->prunable('trusted-devices', TrustedDevicesPrunable::class, fn (): bool => $this->isEnabled() && $this->shouldRememberTwoFactorOnDevice());
    }

    public function validate(Fortress $fortress): void
    {
        if ($this->getTwoFactorSetupFeature()->isEnabled() && ! $this->getTwoFactorChallengeFeature()->isEnabled()) {
            throw TwoFactorConfigurationException::setupWithoutChallenge($fortress->getId());
        }

        if ($this->getTwoFactorSetupFeature()->isEnabled()) {
            $fortress->ensurePasswordConfirmation('twoFactor');
        }

        // By its id, without depending on the package: whoever reads the inbox would pass both factors.
        if ($this->getTwoFactorMethod() === TwoFactorMethod::Email && $fortress->hasPlugin('email-login')) {
            throw TwoFactorConfigurationException::emailWithEmailLogin($fortress->getId());
        }
    }

    public function getTwoFactorFailuresAlert(): int|false
    {
        return $this->failuresAlertThreshold;
    }

    /**
     * Records a security event once, when the failures within the hour reach the threshold.
     */
    public function recordFailure(Model $user): void
    {
        $threshold = $this->getTwoFactorFailuresAlert();

        if ($threshold === false) {
            return;
        }

        /** @var Model&Authenticatable $user */
        $key = $this->throttleKey('two-factor-failures|'.$user->getAuthIdentifier(), includeIp: false);

        if ($this->rateLimiter()->hit($key, static::FAILURES_DECAY_SECONDS) === $threshold) {
            $this->fortress->recordAccountEvent($user, TwoFactorAccountEvent::TwoFactorFailures, ['count' => $threshold]);
        }
    }

    protected function throttledFortress(): Fortress
    {
        return $this->fortress;
    }

    public function getTwoFactorChallengeFeature(): TwoFactorChallengeFeature
    {
        return $this->fortress->getFeature(TwoFactorChallengeFeature::class);
    }

    public function getTwoFactorSetupFeature(): TwoFactorSetupFeature
    {
        return $this->fortress->getFeature(TwoFactorSetupFeature::class);
    }

    public function getTwoFactorSetupUrl(): ?string
    {
        return $this->getTwoFactorSetupFeature()->getUrl();
    }

    public function getTwoFactorChallengeUrl(): ?string
    {
        return $this->getTwoFactorChallengeFeature()->getUrl();
    }

    /**
     * While its setup or its challenge is on.
     */
    public function isEnabled(): bool
    {
        return $this->getTwoFactorChallengeFeature()->isEnabled()
            || $this->getTwoFactorSetupFeature()->isEnabled();
    }

    /**
     * Only what is passed changes: calling it again keeps the rest.
     * `failuresAlert` is how many failed verifications within an hour record a security event, or false for none.
     * `phoneCountryCode` is the country calling code, like `55`, of the numbers typed without `+`.
     *
     * @param  string|Closure|array<int, string>|false|null  $twoFactorChallengeRouteAction
     * @param  list<string>|null  $twoFactorChallengeAliases
     * @param  string|Closure|array<int, string>|false|null  $twoFactorSetupRouteAction
     * @param  list<string>|null  $twoFactorSetupAliases
     */
    public function configure(
        ?bool $twoFactorChallenge = null,
        string|Closure|array|false|null $twoFactorChallengeRouteAction = null,
        ?string $twoFactorChallengeRouteSlug = null,
        ?string $twoFactorChallengeRouteName = null,
        string|Closure|null $twoFactorChallengeResponse = null,
        int|false|null $twoFactorChallengeMaxAttempts = null,
        BackedEnum|string|null $twoFactorChallengeLayout = null,
        ?array $twoFactorChallengeAliases = null,
        ?bool $twoFactorSetup = null,
        string|Closure|array|false|null $twoFactorSetupRouteAction = null,
        ?string $twoFactorSetupRouteSlug = null,
        ?string $twoFactorSetupRouteName = null,
        string|Closure|null $twoFactorSetupResponse = null,
        int|false|null $twoFactorSetupMaxAttempts = null,
        BackedEnum|string|null $twoFactorSetupLayout = null,
        ?array $twoFactorSetupAliases = null,
        TwoFactorMethod|string|null $method = null,
        int|false|null $twoFactorChallengeExpireSeconds = null,
        int|false|null $twoFactorChallengeResendMaxAttempts = null,
        ?int $twoFactorChallengeResendDecaySeconds = null,
        int|false|null $twoFactorSetupExpireSeconds = null,
        int|false|null $twoFactorSetupResendMaxAttempts = null,
        ?int $twoFactorSetupResendDecaySeconds = null,
        ?bool $rememberOnDevice = null,
        ?int $rememberForDays = null,
        ?bool $requireSetupOnLogin = null,
        ?Closure $requireWhen = null,
        ?int $gracePeriodDays = null,
        ?Closure $sendEmailCodeUsing = null,
        ?Closure $sendSmsCodeUsing = null,
        ?Closure $resolveSmsRecipientUsing = null,
        ?string $phoneCountryCode = null,
        int|false|null $failuresAlert = null,
    ): static {
        $this->configureFeature($this->getTwoFactorChallengeFeature(), $twoFactorChallenge, $twoFactorChallengeRouteAction, $twoFactorChallengeRouteSlug, $twoFactorChallengeRouteName, $twoFactorChallengeResponse, $twoFactorChallengeMaxAttempts, $twoFactorChallengeLayout, $twoFactorChallengeAliases);
        $this->configureFeature($this->getTwoFactorSetupFeature(), $twoFactorSetup, $twoFactorSetupRouteAction, $twoFactorSetupRouteSlug, $twoFactorSetupRouteName, $twoFactorSetupResponse, $twoFactorSetupMaxAttempts, $twoFactorSetupLayout, $twoFactorSetupAliases);

        $this->twoFactorMethod = match (true) {
            is_string($method) => TwoFactorMethod::tryFrom($method) ?? throw TwoFactorConfigurationException::unknownMethod($this->fortress->getId(), $method),
            default => $method ?? $this->twoFactorMethod,
        };
        $this->twoFactorChallengeExpireSeconds = $twoFactorChallengeExpireSeconds ?? $this->twoFactorChallengeExpireSeconds;
        $this->twoFactorChallengeResendMaxAttempts = $twoFactorChallengeResendMaxAttempts ?? $this->twoFactorChallengeResendMaxAttempts;
        $this->twoFactorChallengeResendDecaySeconds = $this->resendDecaySeconds($twoFactorChallengeResendDecaySeconds) ?? $this->twoFactorChallengeResendDecaySeconds;
        $this->twoFactorSetupExpireSeconds = $twoFactorSetupExpireSeconds ?? $this->twoFactorSetupExpireSeconds;
        $this->twoFactorSetupResendMaxAttempts = $twoFactorSetupResendMaxAttempts ?? $this->twoFactorSetupResendMaxAttempts;
        $this->twoFactorSetupResendDecaySeconds = $this->resendDecaySeconds($twoFactorSetupResendDecaySeconds) ?? $this->twoFactorSetupResendDecaySeconds;
        $this->twoFactorRememberOnDevice = $rememberOnDevice ?? $this->twoFactorRememberOnDevice;
        $this->twoFactorRememberForDays = $rememberForDays ?? $this->twoFactorRememberForDays;
        $this->twoFactorRequireSetupOnLogin = $requireSetupOnLogin ?? $this->twoFactorRequireSetupOnLogin;
        $this->twoFactorRequirementPolicy = $requireWhen ?? $this->twoFactorRequirementPolicy;
        $this->twoFactorGracePeriodDays = $gracePeriodDays ?? $this->twoFactorGracePeriodDays;
        $this->twoFactorSendEmailCodeUsing = $sendEmailCodeUsing ?? $this->twoFactorSendEmailCodeUsing;
        $this->twoFactorSendSmsCodeUsing = $sendSmsCodeUsing ?? $this->twoFactorSendSmsCodeUsing;
        $this->twoFactorResolveSmsRecipientUsing = $resolveSmsRecipientUsing ?? $this->twoFactorResolveSmsRecipientUsing;

        if ($phoneCountryCode !== null) {
            $this->twoFactorPhoneCountryCode = $this->normalizePhoneCountryCode($phoneCountryCode);
        }

        if ($failuresAlert !== null) {
            $this->failuresAlertThreshold = $failuresAlert !== false && $failuresAlert > 0 ? $failuresAlert : false;
        }

        return $this;
    }

    public function requiresTwoFactorChallenge(?Authenticatable $user): bool
    {
        if (! $this->getTwoFactorChallengeFeature()->isEnabled()) {
            return false;
        }

        if (! $user instanceof Authenticatable) {
            return false;
        }

        // Without a secret there is no code to ask for: the policy sends the user to setup instead.
        // With one, the policy cannot waive the challenge for a user who turned it on.
        if (! app(TwoFactorUser::class)->hasTwoFactorEnabled($user, $this->fortress)) {
            return false;
        }

        return ! $this->shouldSkipTwoFactorForRememberedDevice($user);
    }

    public function getTwoFactorSetupMiddleware(): ?string
    {
        return $this->getTwoFactorSetupFeature()->isEnabled()
            ? RedirectIfTwoFactorSetupRequired::class
            : null;
    }

    public function requiresTwoFactorSetup(?Authenticatable $user): bool
    {
        if (! $this->getTwoFactorSetupFeature()->isEnabled()) {
            return false;
        }

        if (! $user instanceof Authenticatable) {
            return false;
        }

        $twoFactorUser = app(TwoFactorUser::class);

        if (! $twoFactorUser->canStoreTwoFactorSecret($user) || $twoFactorUser->hasTwoFactorEnabled($user, $this->fortress)) {
            return false;
        }

        $required = $this->shouldRequireTwoFactorSetupOnLogin()
            || $this->twoFactorRequiredByPolicy($user, false) === true;

        return $required && ! $this->isWithinTwoFactorGracePeriod($user);
    }

    public function isTwoFactorRequiredFor(Authenticatable $user): bool
    {
        return $this->shouldRequireTwoFactorSetupOnLogin()
            || $this->twoFactorRequiredByPolicy($user, true) === true;
    }

    protected function twoFactorRequiredByPolicy(Authenticatable $user, bool $isEnabled): ?bool
    {
        if (! $this->twoFactorRequirementPolicy instanceof Closure) {
            return null;
        }

        $required = ($this->twoFactorRequirementPolicy)($user, $this->fortress, $isEnabled);

        return is_bool($required) ? $required : null;
    }

    public function shouldRequireTwoFactorSetupOnLogin(): bool
    {
        return $this->twoFactorRequireSetupOnLogin;
    }

    public function startTwoFactorChallenge(Authenticatable $user, bool $remember = true): void
    {
        $manager = app(TwoFactorUser::class);
        $method = $manager->getTwoFactorMethod($user, $this->fortress);

        // Before the challenge is replaced: a refused one keeps the code already sent.
        if ($method->requiresDelivery()) {
            $this->reserveTwoFactorChallengeDelivery($user);
        }

        $this->twoFactorSessionManager()->startChallenge($this->fortress, $user, $remember, $method);

        if ($method->requiresDelivery()) {
            $this->dispatchTwoFactorChallengeCode($user, $method);
        }
    }

    /**
     * One limit for every code sent, on logging in or asking again, and a cap for the day: each SMS
     * costs, and whoever knows the password could otherwise keep sending them.
     */
    protected function reserveTwoFactorChallengeDelivery(Authenticatable $user): void
    {
        $maxAttempts = $this->getTwoFactorChallengeResendMaxAttempts();
        $onLockout = fn (int $seconds): never => throw TwoFactorChallengeException::rateLimited($seconds);
        $key = $this->twoFactorChallengeDeliveryThrottleKeyPart($user);

        $this->reserveAttempt(
            $this->throttleKey($key, includeIp: false),
            $maxAttempts,
            $onLockout,
            $this->getTwoFactorChallengeResendDecaySeconds(),
        );

        $this->reserveAttempt(
            $this->throttleKey('daily|'.$key, includeIp: false),
            $this->shouldThrottle($maxAttempts) ? static::DAILY_DELIVERIES : false,
            $onLockout,
            86400,
        );
    }

    /**
     * @return array<string, mixed>|null
     */
    public function getTwoFactorChallengeSession(): ?array
    {
        return $this->twoFactorSessionManager()->getChallenge($this->fortress);
    }

    public function hasPendingTwoFactorChallenge(): bool
    {
        return $this->hasPendingTwoFactorSession($this->getTwoFactorChallengeSession());
    }

    public function clearTwoFactorChallenge(): void
    {
        $this->twoFactorSessionManager()->clearChallenge($this->fortress);
    }

    public function getPendingTwoFactorChallengeUser(): ?Authenticatable
    {
        return $this->resolveUserFromTwoFactorSession($this->getTwoFactorChallengeSession());
    }

    public function getTwoFactorChallengeRemember(): bool
    {
        return $this->rememberFromTwoFactorSession($this->getTwoFactorChallengeSession());
    }

    public function getPendingTwoFactorChallengeMethod(): TwoFactorMethod
    {
        return $this->resolveTwoFactorMethodFromSession($this->getTwoFactorChallengeSession(), TwoFactorMethod::Totp);
    }

    public function resendPendingTwoFactorChallengeCode(): bool
    {
        $user = $this->getPendingTwoFactorChallengeUser();

        if (! $user instanceof Model) {
            return false;
        }

        $method = $this->getPendingTwoFactorChallengeMethod();

        if (! $method->requiresDelivery()) {
            return false;
        }

        $this->reserveTwoFactorChallengeDelivery($user);

        return $this->dispatchTwoFactorChallengeCode($user, $method);
    }

    protected function dispatchTwoFactorChallengeCode(Authenticatable $user, TwoFactorMethod $method): bool
    {
        $secret = app(TwoFactorUser::class)->getTwoFactorSecret($user, $this->fortress);

        if (! is_string($secret) || blank($secret)) {
            return false;
        }

        $code = app(DeliveredCodes::class)->issue($this->getTwoFactorChallengeSessionKey(), $this->getTwoFactorChallengeExpireSeconds());

        if ($code === null) {
            return false;
        }

        $this->dispatchTwoFactorCode($user, $method, $code, 'challenge');

        return true;
    }

    /**
     * @param  array<string, mixed>|null  $session
     */
    protected function hasPendingTwoFactorSession(?array $session): bool
    {
        return filled($session['user_id'] ?? null);
    }

    /**
     * @param  array<string, mixed>|null  $session
     */
    protected function resolveUserFromTwoFactorSession(?array $session): ?Authenticatable
    {
        if (! $session) {
            return null;
        }

        $user = $this->fortress->findUserProvider()?->retrieveById($session['user_id'] ?? null);

        return $user instanceof Authenticatable && $this->twoFactorSessionManager()->hasSamePassword($session, $user) ? $user : null;
    }

    /**
     * @param  array<string, mixed>|null  $session
     */
    protected function rememberFromTwoFactorSession(?array $session): bool
    {
        return (bool) ($session['remember'] ?? false);
    }

    /**
     * @param  array<string, mixed>|null  $session
     */
    protected function resolveTwoFactorMethodFromSession(?array $session, TwoFactorMethod $fallback): TwoFactorMethod
    {
        $method = TwoFactorMethod::tryFrom((string) ($session['method'] ?? ''));

        return $method ?? $fallback;
    }

    public function startPendingTwoFactorSetup(Authenticatable $user, bool $remember = true, ?TwoFactorMethod $method = null): void
    {
        $method ??= $this->getTwoFactorMethod();

        // A setup left by another login in this browser must not be offered to this user.
        $this->clearTwoFactorSetup();
        $this->twoFactorSessionManager()->startPendingSetup($this->fortress, $user, $remember, $method);
    }

    /**
     * @return array<string, mixed>|null
     */
    public function getPendingTwoFactorSetupSession(): ?array
    {
        return $this->twoFactorSessionManager()->getPendingSetup($this->fortress);
    }

    public function hasPendingTwoFactorSetup(): bool
    {
        return $this->hasPendingTwoFactorSession($this->getPendingTwoFactorSetupSession());
    }

    public function getPendingTwoFactorSetupUser(): ?Authenticatable
    {
        return $this->resolveUserFromTwoFactorSession($this->getPendingTwoFactorSetupSession());
    }

    public function getPendingTwoFactorSetupRemember(): bool
    {
        return $this->rememberFromTwoFactorSession($this->getPendingTwoFactorSetupSession());
    }

    public function getPendingTwoFactorSetupMethod(): TwoFactorMethod
    {
        return $this->resolveTwoFactorMethodFromSession($this->getPendingTwoFactorSetupSession(), $this->getTwoFactorMethod());
    }

    public function finishPendingTwoFactorSetup(): void
    {
        $this->twoFactorSessionManager()->finishPendingSetup($this->fortress);
    }

    /**
     * Set up by this login, which waits for the user to continue once they have kept the recovery codes.
     */
    public function hasFinishedPendingTwoFactorSetup(): bool
    {
        return ($this->getPendingTwoFactorSetupSession()['finished'] ?? false) === true;
    }

    /**
     * Logging in goes on with the next step, or ends: null when the setup isn't finished, or the login is gone.
     */
    public function completePendingTwoFactorSetupLogin(): ?PostAuthenticationFlowResult
    {
        $user = $this->getPendingTwoFactorSetupUser();

        if (! $user instanceof Authenticatable) {
            $this->clearPendingTwoFactorSetup();

            return null;
        }

        if (! $this->hasFinishedPendingTwoFactorSetup()) {
            return null;
        }

        try {
            return app(PostAuthenticationFlow::class)->complete('two-factor-setup', $user, ['two_factor' => 'setup'], $this->fortress);
        } catch (AuthenticationStepNotPendingException) {
            // The login expired or was replaced meanwhile: the user logs in again, with the two-factor set up.
            $this->clearPendingTwoFactorSetup();

            return null;
        }
    }

    public function clearPendingTwoFactorSetup(): void
    {
        $this->twoFactorSessionManager()->clearPendingSetup($this->fortress);
    }

    public function getPendingTwoFactorSetupSessionKey(): string
    {
        return $this->twoFactorSessionKey('pending-setup');
    }

    public function shouldRememberTwoFactorOnDevice(): bool
    {
        return $this->twoFactorRememberOnDevice;
    }

    public function getTwoFactorRememberForDays(): int
    {
        return max(1, $this->twoFactorRememberForDays);
    }

    public function rememberTwoFactorOnCurrentDevice(Model $user): void
    {
        /** @var Model&Authenticatable $user */
        $this->twoFactorTrustedDeviceManager()->remember(
            fortress: $this->fortress,
            user: $user,
            enabled: $this->shouldRememberTwoFactorOnDevice(),
            days: $this->getTwoFactorRememberForDays(),
            cookieName: $this->getTwoFactorRememberDeviceCookieName(),
        );
    }

    public function forgetRememberedTwoFactorDevice(): void
    {
        $this->twoFactorTrustedDeviceManager()->forget($this->getTwoFactorRememberDeviceCookieName());
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    public function listTrustedTwoFactorDevices(Model $user): array
    {
        /** @var Model&Authenticatable $user */
        return $this->twoFactorTrustedDeviceManager()->list($this->fortress, $user);
    }

    public function revokeTrustedTwoFactorDevice(Model $user, int $deviceId): bool
    {
        /** @var Model&Authenticatable $user */
        return $this->twoFactorTrustedDeviceManager()->revoke($this->fortress, $user, $deviceId);
    }

    public function revokeAllTrustedTwoFactorDevices(Model $user): int
    {
        /** @var Model&Authenticatable $user */
        return $this->twoFactorTrustedDeviceManager()->revokeAll($this->fortress, $user);
    }

    public function revokeTrustedTwoFactorDevicesEverywhere(Model $user): int
    {
        /** @var Model&Authenticatable $user */
        return $this->twoFactorTrustedDeviceManager()->revokeEverywhere($this->fortress, $user);
    }

    public function getTwoFactorChallengeSessionKey(): string
    {
        return $this->twoFactorSessionKey('challenge');
    }

    /**
     * `$phone` is the number an SMS setup sends its code to, saved once it is confirmed.
     */
    public function startTwoFactorSetup(string $secret, ?TwoFactorMethod $method = null, ?Authenticatable $user = null, ?string $phone = null): void
    {
        $method ??= $this->getTwoFactorMethod();

        $this->twoFactorSessionManager()->startSetup($this->fortress, $secret, $method, $user?->getAuthIdentifier(), $phone);
    }

    /**
     * Whether setting up SMS asks for the number: not when the application tells it with `resolveSmsRecipientUsing`.
     */
    public function asksForTwoFactorPhone(): bool
    {
        return ! $this->twoFactorResolveSmsRecipientUsing instanceof Closure;
    }

    /**
     * The country calling code (`55`) a number typed without `+` is taken as from, or null to refuse it. Without
     * `phoneCountryCode`, the one of `guardian-two-factor.phone_country_code`, which a package can set for every fortress.
     */
    public function getTwoFactorPhoneCountryCode(): ?string
    {
        if ($this->twoFactorPhoneCountryCode !== null) {
            return $this->twoFactorPhoneCountryCode;
        }

        $configured = config('guardian-two-factor.phone_country_code');

        return filled($configured) ? $this->normalizePhoneCountryCode((string) $configured) : null;
    }

    protected function resendDecaySeconds(?int $seconds): ?int
    {
        return $seconds === null || $seconds > 0
            ? $seconds
            : throw TwoFactorConfigurationException::invalidResendDecaySeconds($this->fortress->getId(), $seconds);
    }

    protected function normalizePhoneCountryCode(string $code): string
    {
        return preg_match('/^\+?([1-9]\d{0,2})$/', $code, $matches) === 1
            ? $matches[1]
            : throw TwoFactorConfigurationException::invalidPhoneCountryCode($this->fortress->getId(), $code);
    }

    /**
     * With `$user`, only the setup started for that user: another one may have left its own in this browser.
     *
     * @return array<string, mixed>|null
     */
    public function getTwoFactorSetupSession(?Authenticatable $user = null): ?array
    {
        $session = $this->twoFactorSessionManager()->getSetup($this->fortress);
        $owner = $session['user_id'] ?? null;

        if ($user instanceof Authenticatable && $owner !== null && (string) $owner !== (string) $user->getAuthIdentifier()) {
            return null;
        }

        return $session;
    }

    public function getTwoFactorSetupMethod(?Authenticatable $user): TwoFactorMethod
    {
        return $this->resolveTwoFactorMethodFromSession($this->getTwoFactorSetupSession($user), $this->getTwoFactorMethod());
    }

    public function clearTwoFactorSetup(): void
    {
        $this->twoFactorSessionManager()->clearSetup($this->fortress);
    }

    public function getTwoFactorSetupSessionKey(): string
    {
        return $this->twoFactorSessionKey('setup');
    }

    /**
     * Where the session keeps the keyed hash of the secret it was logged in with.
     */
    public function getTwoFactorFingerprintSessionKey(): string
    {
        return $this->twoFactorSessionKey('fingerprint');
    }

    public function getTwoFactorChallengeExpireSeconds(): int|false
    {
        return $this->twoFactorChallengeExpireSeconds;
    }

    public function getTwoFactorSetupExpireSeconds(): int|false
    {
        return $this->twoFactorSetupExpireSeconds;
    }

    public function getTwoFactorMethod(): TwoFactorMethod
    {
        return $this->twoFactorMethod;
    }

    /**
     * `$phone` sends an SMS to that number, like the one a setup is confirming, instead of the user's.
     */
    public function dispatchTwoFactorCode(Authenticatable $user, TwoFactorMethod $method, string $code, string $context, ?string $phone = null): void
    {
        $this->twoFactorDeliveryManager()->dispatch(
            fortress: $this->fortress,
            user: $user,
            method: $method,
            code: $code,
            context: $context,
            sendEmailCodeUsing: $this->twoFactorSendEmailCodeUsing,
            sendSmsCodeUsing: $this->twoFactorSendSmsCodeUsing,
            resolveSmsRecipientUsing: $phone !== null ? fn (): string => $phone : $this->twoFactorResolveSmsRecipientUsing,
        );
    }

    protected function shouldSkipTwoFactorForRememberedDevice(Authenticatable $user): bool
    {
        return $this->twoFactorTrustedDeviceManager()->shouldSkipChallenge(
            fortress: $this->fortress,
            user: $user,
            enabled: $this->shouldRememberTwoFactorOnDevice(),
            cookieName: $this->getTwoFactorRememberDeviceCookieName(),
        );
    }

    /**
     * The days a new account may still log in without setting up the two-factor it is required to have.
     * Counted from its creation: without a creation date, there is no grace period.
     */
    protected function isWithinTwoFactorGracePeriod(Authenticatable $user): bool
    {
        if (! is_int($this->twoFactorGracePeriodDays) || $this->twoFactorGracePeriodDays <= 0 || ! $user instanceof Model) {
            return false;
        }

        $createdAtColumn = $user->getCreatedAtColumn();

        if (! $createdAtColumn || ! $user->usesTimestamps()) {
            return false;
        }

        $createdAt = UserAttributes::get($user, $createdAtColumn);

        return $createdAt instanceof CarbonInterface
            && now()->lessThanOrEqualTo($createdAt->copy()->addDays($this->twoFactorGracePeriodDays));
    }

    protected function getTwoFactorRememberDeviceCookieName(): string
    {
        return "guardian_{$this->fortress->getId()}_remember_2fa";
    }

    protected function twoFactorSessionKey(string $suffix): string
    {
        return "guardian.{$this->fortress->getId()}.two-factor.{$suffix}";
    }

    public function getTwoFactorChallengeResendMaxAttempts(): int|false
    {
        return $this->twoFactorChallengeResendMaxAttempts;
    }

    public function getTwoFactorChallengeResendDecaySeconds(): int
    {
        return $this->twoFactorChallengeResendDecaySeconds;
    }

    public function getTwoFactorSetupResendMaxAttempts(): int|false
    {
        return $this->twoFactorSetupResendMaxAttempts;
    }

    public function getTwoFactorSetupResendDecaySeconds(): int
    {
        return $this->twoFactorSetupResendDecaySeconds;
    }

    protected function twoFactorChallengeDeliveryThrottleKeyPart(Authenticatable $user): string
    {
        return implode('|', array_filter([
            '2fa-challenge-delivery',
            $this->fortress->getId(),
            $this->fortress->getGuard(),
            (string) $user->getAuthIdentifier(),
        ]));
    }

    protected function twoFactorSessionManager(): TwoFactorSessionManager
    {
        return app(TwoFactorSessionManager::class);
    }

    protected function twoFactorDeliveryManager(): TwoFactorDeliveryManager
    {
        return app(TwoFactorDeliveryManager::class);
    }

    protected function twoFactorTrustedDeviceManager(): TwoFactorTrustedDeviceManager
    {
        return app(TwoFactorTrustedDeviceManager::class);
    }
}

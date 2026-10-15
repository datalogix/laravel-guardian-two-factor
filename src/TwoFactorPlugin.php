<?php

namespace Datalogix\GuardianTwoFactor;

use BackedEnum;
use Carbon\CarbonInterface;
use Closure;
use Datalogix\Guardian\Actions\Concerns\HasRateLimiter;
use Datalogix\Guardian\Enums\Framework;
use Datalogix\Guardian\Exceptions\UnsupportedAuthGuardException;
use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\Guardian\Response\Redirector;
use Datalogix\Guardian\Support\PostAuthenticationFlow;
use Datalogix\Guardian\Support\UserAttributes;
use Datalogix\GuardianPluginKit\AbstractPlugin;
use Datalogix\GuardianPluginKit\Exceptions\PasswordConfirmationConfigurationException;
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
use Datalogix\GuardianTwoFactor\Support\TwoFactor\PendingTwoFactorChallengeStep;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\PendingTwoFactorSetupStep;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TwoFactorDeliveryManager;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TwoFactorSessionFingerprint;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TwoFactorSessionManager;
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
     * Codes sent by e-mail or SMS on signing in, per account and day: off with `challengeResendMaxAttempts: false`.
     */
    public const DAILY_DELIVERIES = 10;

    public const FAILURES_DECAY_SECONDS = 3600;

    protected Fortress $fortress;

    /**
     * @var array<string, mixed>
     */
    protected array $options;

    protected int|false $twoFactorChallengeExpireSeconds = 600;

    protected int|false $twoFactorSetupExpireSeconds = 600;

    protected int|false $twoFactorChallengeResendMaxAttempts = 3;

    protected int|false $twoFactorChallengeResendDecaySeconds = 300;

    protected int|false $twoFactorSetupResendMaxAttempts = 3;

    protected int|false $twoFactorSetupResendDecaySeconds = 300;

    protected bool $twoFactorRememberOnDevice = false;

    protected int $twoFactorRememberForDays = 30;

    protected ?Closure $twoFactorRequirementPolicy = null;

    protected ?int $twoFactorGracePeriodDays = null;

    protected bool $twoFactorRequireSetupOnLogin = false;

    protected TwoFactorMethod $twoFactorMethod = TwoFactorMethod::Totp;

    protected ?Closure $twoFactorSendEmailCodeUsing = null;

    protected ?Closure $twoFactorSendSmsCodeUsing = null;

    protected ?Closure $twoFactorResolveSmsRecipientUsing = null;

    protected int|false $failuresAlertThreshold = 5;

    /**
     * Takes what `configure()` takes.
     */
    public function __construct(
        string|Closure|array|false|null $challengeRouteAction = null,
        ?string $challengeRouteSlug = null,
        ?string $challengeRouteName = null,
        string|Closure|null $challengeResponse = null,
        int|false|null $challengeMaxAttempts = null,
        BackedEnum|string|null $challengeLayout = null,
        string|Closure|array|false|null $setupRouteAction = null,
        ?string $setupRouteSlug = null,
        ?string $setupRouteName = null,
        string|Closure|null $setupResponse = null,
        int|false|null $setupMaxAttempts = null,
        BackedEnum|string|null $setupLayout = null,
        TwoFactorMethod|string|null $method = null,
        int|false|null $challengeExpireSeconds = null,
        int|false|null $challengeResendMaxAttempts = null,
        int|false|null $challengeResendDecaySeconds = null,
        int|false|null $setupExpireSeconds = null,
        int|false|null $setupResendMaxAttempts = null,
        int|false|null $setupResendDecaySeconds = null,
        ?bool $rememberOnDevice = null,
        ?int $rememberForDays = null,
        ?bool $requireSetupOnLogin = null,
        ?Closure $requireWhen = null,
        ?int $gracePeriodDays = null,
        ?Closure $sendEmailCodeUsing = null,
        ?Closure $sendSmsCodeUsing = null,
        ?Closure $resolveSmsRecipientUsing = null,
        int|false|null $failuresAlert = null,
    ) {
        $this->options = array_filter(get_defined_vars(), fn ($value) => $value !== null);
    }

    public function getId(): string
    {
        return 'two-factor';
    }

    public static function for(Fortress $fortress): static
    {
        return $fortress->getPlugin(static::class);
    }

    /**
     * Whether the fortress has the plugin, with its setup or its challenge on.
     */
    public static function enabledFor(Fortress $fortress): bool
    {
        return $fortress->hasPlugin(static::class) && static::for($fortress)->hasAnyTwoFactorFeature();
    }

    public function register(Fortress $fortress): void
    {
        $this->fortress = $fortress;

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

        $this->configure(...$this->options);

        $migrations = dirname(__DIR__).'/database/migrations/';

        $fortress
            ->authenticationStep('two-factor-challenge', PendingTwoFactorChallengeStep::class)
            ->authenticationStep('two-factor-setup', PendingTwoFactorSetupStep::class)
            ->sessionFingerprint('two-factor', TwoFactorSessionFingerprint::class, fn () => $this->hasAnyTwoFactorFeature())
            ->signedInRequirement(
                'two-factor-setup',
                fn (?Authenticatable $user) => $this->hasPendingTwoFactorSetup()
                    || ($user instanceof Model && $this->requiresTwoFactorSetup($user)),
                fn () => Redirector::redirect($this->twoFactorSetupUrl()),
                before: 'email-verification',
            )
            ->authenticatedRouteMiddleware([fn () => $this->getTwoFactorSetupMiddleware()])
            ->signedInPage('two-factor-setup', 'Two-factor authentication', order: 30)
            ->migration($migrations.'2026_01_01_000000_add_two_factor_columns_to_users_table.php', fn () => $this->hasAnyTwoFactorFeature())
            ->migration(
                $migrations.'2026_01_01_000001_create_two_factor_trusted_devices_table.php',
                fn () => $this->hasAnyTwoFactorFeature() && $this->shouldRememberTwoFactorDevice(),
            )
            ->prunable('trusted-devices', TrustedDevicesPrunable::class, fn () => $this->hasAnyTwoFactorFeature() && $this->shouldRememberTwoFactorDevice());
    }

    public function validate(Fortress $fortress): void
    {
        if ($this->getTwoFactorSetupFeature()->hasFeature() && ! $this->getTwoFactorChallengeFeature()->hasFeature()) {
            throw TwoFactorConfigurationException::setupWithoutChallenge($fortress->getId());
        }

        if ($this->getTwoFactorSetupFeature()->hasFeature() && ! $fortress->getPasswordConfirmationFeature()->hasFeature()) {
            throw PasswordConfirmationConfigurationException::missing($fortress->getId(), 'twoFactor');
        }
    }

    public function getFortress(): Fortress
    {
        return $this->fortress;
    }

    public function getFailuresAlertThreshold(): int|false
    {
        return $this->failuresAlertThreshold;
    }

    /**
     * Records a security event once, when the failures within the hour reach the threshold.
     */
    public function recordFailure(Model $user): void
    {
        $threshold = $this->getFailuresAlertThreshold();

        if ($threshold === false) {
            return;
        }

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

    public function twoFactorSetupUrl(): ?string
    {
        return $this->getTwoFactorSetupFeature()->getUrl();
    }

    public function twoFactorChallengeUrl(): ?string
    {
        return $this->getTwoFactorChallengeFeature()->getUrl();
    }

    public function hasAnyTwoFactorFeature(): bool
    {
        return $this->getTwoFactorChallengeFeature()->hasFeature()
            || $this->getTwoFactorSetupFeature()->hasFeature();
    }

    /**
     * Only what is passed changes: calling it again keeps the rest.
     * `failuresAlert` is how many failed verifications within an hour record a security event, or false for none.
     */
    public function configure(
        string|Closure|array|false|null $challengeRouteAction = null,
        ?string $challengeRouteSlug = null,
        ?string $challengeRouteName = null,
        string|Closure|null $challengeResponse = null,
        int|false|null $challengeMaxAttempts = null,
        BackedEnum|string|null $challengeLayout = null,
        string|Closure|array|false|null $setupRouteAction = null,
        ?string $setupRouteSlug = null,
        ?string $setupRouteName = null,
        string|Closure|null $setupResponse = null,
        int|false|null $setupMaxAttempts = null,
        BackedEnum|string|null $setupLayout = null,
        TwoFactorMethod|string|null $method = null,
        int|false|null $challengeExpireSeconds = null,
        int|false|null $challengeResendMaxAttempts = null,
        int|false|null $challengeResendDecaySeconds = null,
        int|false|null $setupExpireSeconds = null,
        int|false|null $setupResendMaxAttempts = null,
        int|false|null $setupResendDecaySeconds = null,
        ?bool $rememberOnDevice = null,
        ?int $rememberForDays = null,
        ?bool $requireSetupOnLogin = null,
        ?Closure $requireWhen = null,
        ?int $gracePeriodDays = null,
        ?Closure $sendEmailCodeUsing = null,
        ?Closure $sendSmsCodeUsing = null,
        ?Closure $resolveSmsRecipientUsing = null,
        int|false|null $failuresAlert = null,
    ): static {
        $this->getTwoFactorChallengeFeature()->configure(
            $challengeRouteAction,
            $challengeRouteSlug,
            $challengeRouteName,
            $challengeResponse,
            $challengeMaxAttempts,
            $challengeLayout,
        );

        $this->getTwoFactorSetupFeature()->configure(
            $setupRouteAction,
            $setupRouteSlug,
            $setupRouteName,
            $setupResponse,
            $setupMaxAttempts,
            $setupLayout,
        );

        $this->twoFactorMethod = match (true) {
            is_string($method) => TwoFactorMethod::tryFrom($method) ?? throw TwoFactorConfigurationException::unknownMethod($this->fortress->getId(), $method),
            default => $method ?? $this->twoFactorMethod,
        };
        $this->twoFactorChallengeExpireSeconds = $challengeExpireSeconds ?? $this->twoFactorChallengeExpireSeconds;
        $this->twoFactorChallengeResendMaxAttempts = $challengeResendMaxAttempts ?? $this->twoFactorChallengeResendMaxAttempts;
        $this->twoFactorChallengeResendDecaySeconds = $challengeResendDecaySeconds ?? $this->twoFactorChallengeResendDecaySeconds;
        $this->twoFactorSetupExpireSeconds = $setupExpireSeconds ?? $this->twoFactorSetupExpireSeconds;
        $this->twoFactorSetupResendMaxAttempts = $setupResendMaxAttempts ?? $this->twoFactorSetupResendMaxAttempts;
        $this->twoFactorSetupResendDecaySeconds = $setupResendDecaySeconds ?? $this->twoFactorSetupResendDecaySeconds;
        $this->twoFactorRememberOnDevice = $rememberOnDevice ?? $this->twoFactorRememberOnDevice;
        $this->twoFactorRememberForDays = $rememberForDays ?? $this->twoFactorRememberForDays;
        $this->twoFactorRequireSetupOnLogin = $requireSetupOnLogin ?? $this->twoFactorRequireSetupOnLogin;
        $this->twoFactorRequirementPolicy = $requireWhen ?? $this->twoFactorRequirementPolicy;
        $this->twoFactorGracePeriodDays = $gracePeriodDays ?? $this->twoFactorGracePeriodDays;
        $this->twoFactorSendEmailCodeUsing = $sendEmailCodeUsing ?? $this->twoFactorSendEmailCodeUsing;
        $this->twoFactorSendSmsCodeUsing = $sendSmsCodeUsing ?? $this->twoFactorSendSmsCodeUsing;
        $this->twoFactorResolveSmsRecipientUsing = $resolveSmsRecipientUsing ?? $this->twoFactorResolveSmsRecipientUsing;

        if ($failuresAlert !== null) {
            $this->failuresAlertThreshold = $failuresAlert !== false && $failuresAlert > 0 ? $failuresAlert : false;
        }

        return $this;
    }

    public function requiresTwoFactorChallenge(?Authenticatable $user): bool
    {
        if (! $this->getTwoFactorChallengeFeature()->hasFeature()) {
            return false;
        }

        if (! $user) {
            return false;
        }

        // Without a secret there is no code to ask for: the policy sends the user to setup instead.
        // With one, the policy cannot waive the challenge for a user who turned it on.
        if (! app(TwoFactorUser::class)->hasTwoFactorEnabled($user, $this->fortress)) {
            return false;
        }

        if ($this->shouldSkipTwoFactorForRememberedDevice($user)) {
            return false;
        }

        return true;
    }

    public function getTwoFactorSetupMiddleware(): ?string
    {
        return $this->getTwoFactorSetupFeature()->hasFeature()
            ? RedirectIfTwoFactorSetupRequired::class
            : null;
    }

    public function requiresTwoFactorSetup(?Authenticatable $user): bool
    {
        if (! $this->getTwoFactorSetupFeature()->hasFeature()) {
            return false;
        }

        if (! $user) {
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
        if (! $this->twoFactorRequirementPolicy) {
            return null;
        }

        $required = ($this->twoFactorRequirementPolicy)($user, $this->fortress, $isEnabled);

        return is_bool($required) ? $required : null;
    }

    public function shouldRequireTwoFactorSetupOnLogin(): bool
    {
        return (bool) $this->twoFactorRequireSetupOnLogin;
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
     * One limit for every code sent, on signing in or asking again, and a cap for the day: each SMS
     * costs, and whoever knows the password could otherwise keep sending them.
     */
    protected function reserveTwoFactorChallengeDelivery(Authenticatable $user): void
    {
        $maxAttempts = $this->getTwoFactorChallengeResendMaxAttempts();
        $onLockout = fn (int $seconds) => throw TwoFactorChallengeException::rateLimited($seconds);
        $key = $this->twoFactorChallengeDeliveryThrottleKeyPart($user);

        $this->reserveAttempt(
            $this->throttleKey($key, includeIp: false),
            $maxAttempts,
            $onLockout,
            $this->getTwoFactorChallengeResendDecaySeconds() ?: null,
        );

        $this->reserveAttempt(
            $this->throttleKey('daily|'.$key, includeIp: false),
            $this->shouldThrottle($maxAttempts) ? static::DAILY_DELIVERIES : false,
            $onLockout,
            86400,
        );
    }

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

    protected function hasPendingTwoFactorSession(?array $session): bool
    {
        return filled($session['user_id'] ?? null);
    }

    protected function resolveUserFromTwoFactorSession(?array $session): ?Authenticatable
    {
        if (! $session) {
            return null;
        }

        try {
            $user = $this->fortress->authProvider()->retrieveById($session['user_id'] ?? null);
        } catch (UnsupportedAuthGuardException) {
            return null;
        }

        return $user instanceof Authenticatable && $this->twoFactorSessionManager()->hasSamePassword($session, $user) ? $user : null;
    }

    protected function rememberFromTwoFactorSession(?array $session): bool
    {
        return (bool) ($session['remember'] ?? false);
    }

    protected function resolveTwoFactorMethodFromSession(?array $session, TwoFactorMethod $fallback): TwoFactorMethod
    {
        $method = TwoFactorMethod::tryFrom((string) ($session['method'] ?? ''));

        return $method ?? $fallback;
    }

    public function startPendingTwoFactorSetup(Authenticatable $user, bool $remember = true, ?TwoFactorMethod $method = null): void
    {
        $method ??= $this->getTwoFactorMethod();

        // A setup left by another sign-in in this browser must not be offered to this user.
        $this->clearTwoFactorSetup();
        $this->twoFactorSessionManager()->startPendingSetup($this->fortress, $user, $remember, $method);
    }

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

    public function completePendingTwoFactorSetupLogin(): bool
    {
        $user = $this->getPendingTwoFactorSetupUser();

        if (! $user) {
            $this->clearPendingTwoFactorSetup();

            return false;
        }

        app(PostAuthenticationFlow::class)->finalize($user, $this->getPendingTwoFactorSetupRemember(), ['two_factor' => 'setup']);

        return true;
    }

    public function clearPendingTwoFactorSetup(): void
    {
        $this->twoFactorSessionManager()->clearPendingSetup($this->fortress);
    }

    public function getPendingTwoFactorSetupSessionKey(): string
    {
        return $this->twoFactorSessionKey('pending-setup');
    }

    public function shouldRememberTwoFactorDevice(): bool
    {
        return (bool) $this->twoFactorRememberOnDevice;
    }

    public function getTwoFactorRememberForDays(): int
    {
        return max(1, $this->twoFactorRememberForDays);
    }

    public function rememberTwoFactorOnCurrentDevice(Model $user): void
    {
        $this->twoFactorTrustedDeviceManager()->remember(
            fortress: $this->fortress,
            user: $user,
            enabled: $this->shouldRememberTwoFactorDevice(),
            days: $this->getTwoFactorRememberForDays(),
            cookieName: $this->getTwoFactorRememberDeviceCookieName(),
        );
    }

    public function forgetRememberedTwoFactorDevice(): void
    {
        $this->twoFactorTrustedDeviceManager()->forget($this->getTwoFactorRememberDeviceCookieName());
    }

    public function listTrustedTwoFactorDevices(Model $user): array
    {
        return $this->twoFactorTrustedDeviceManager()->list($this->fortress, $user);
    }

    public function revokeTrustedTwoFactorDevice(Model $user, int $deviceId): bool
    {
        return $this->twoFactorTrustedDeviceManager()->revoke($this->fortress, $user, $deviceId);
    }

    public function revokeAllTrustedTwoFactorDevices(Model $user): int
    {
        return $this->twoFactorTrustedDeviceManager()->revokeAll($this->fortress, $user);
    }

    public function revokeTrustedTwoFactorDevicesEverywhere(Model $user): int
    {
        return $this->twoFactorTrustedDeviceManager()->revokeEverywhere($this->fortress, $user);
    }

    public function getTwoFactorChallengeSessionKey(): string
    {
        return $this->twoFactorSessionKey('challenge');
    }

    public function startTwoFactorSetup(string $secret, ?TwoFactorMethod $method = null, ?Authenticatable $user = null): void
    {
        $method ??= $this->getTwoFactorMethod();

        $this->twoFactorSessionManager()->startSetup($this->fortress, $secret, $method, $user?->getAuthIdentifier());
    }

    /**
     * With `$user`, only the setup started for that user: another one may have left its own in this browser.
     */
    public function getTwoFactorSetupSession(?Authenticatable $user = null): ?array
    {
        $session = $this->twoFactorSessionManager()->getSetup($this->fortress);
        $owner = $session['user_id'] ?? null;

        if ($user !== null && $owner !== null && (string) $owner !== (string) $user->getAuthIdentifier()) {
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

    public function dispatchTwoFactorCode(Authenticatable $user, TwoFactorMethod $method, string $code, string $context): void
    {
        $this->twoFactorDeliveryManager()->dispatch(
            fortress: $this->fortress,
            user: $user,
            method: $method,
            code: $code,
            context: $context,
            sendEmailCodeUsing: $this->twoFactorSendEmailCodeUsing,
            sendSmsCodeUsing: $this->twoFactorSendSmsCodeUsing,
            resolveSmsRecipientUsing: $this->twoFactorResolveSmsRecipientUsing,
        );
    }

    protected function shouldSkipTwoFactorForRememberedDevice(Authenticatable $user): bool
    {
        return $this->twoFactorTrustedDeviceManager()->shouldSkipChallenge(
            fortress: $this->fortress,
            user: $user,
            enabled: $this->shouldRememberTwoFactorDevice(),
            cookieName: $this->getTwoFactorRememberDeviceCookieName(),
        );
    }

    /**
     * The days a new account may still sign in without setting up the two-factor it is required to have.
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

    public function getTwoFactorChallengeResendDecaySeconds(): int|false
    {
        return $this->twoFactorChallengeResendDecaySeconds;
    }

    public function getTwoFactorSetupResendMaxAttempts(): int|false
    {
        return $this->twoFactorSetupResendMaxAttempts;
    }

    public function getTwoFactorSetupResendDecaySeconds(): int|false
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

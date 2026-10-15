<?php

namespace Datalogix\GuardianTwoFactor\Enums;

use Datalogix\Guardian\Contracts\SecurityEventType;
use Datalogix\Guardian\Fortress;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;

enum TwoFactorAccountEvent: string implements SecurityEventType
{
    /**
     * With this many recovery codes left or fewer, the mail asks for new ones.
     */
    public const LOW_RECOVERY_CODES = 2;

    case TwoFactorChallengeFailed = 'two_factor_challenge_failed';

    case TwoFactorEnabled = 'two_factor_enabled';

    case TwoFactorDisabled = 'two_factor_disabled';

    case RecoveryCodeUsed = 'recovery_code_used';

    case RecoveryCodesRegenerated = 'recovery_codes_regenerated';

    case TrustedDevicesRevoked = 'trusted_devices_revoked';

    case TwoFactorFailures = 'two_factor_failures';

    /**
     * Each failed verification is already kept: the failures reaching the threshold are kept only when asked for.
     */
    public function isKeptByDefault(): bool
    {
        return $this !== self::TwoFactorFailures;
    }

    public function isFailure(): bool
    {
        return $this === self::TwoFactorChallengeFailed;
    }

    public function describe(array $details = []): string
    {
        return match ($this) {
            self::TwoFactorChallengeFailed => __('Failed two-factor verification'),
            self::TrustedDevicesRevoked => __('Trusted devices were revoked'),
            default => $this->label(),
        };
    }

    public function isSecurityEvent(): bool
    {
        return ! in_array($this, [self::TwoFactorChallengeFailed, self::TrustedDevicesRevoked], true);
    }

    public function label(): string
    {
        return match ($this) {
            self::TwoFactorEnabled => __('Two-factor authentication was enabled'),
            self::TwoFactorDisabled => __('Two-factor authentication was disabled'),
            self::RecoveryCodeUsed => __('A recovery code was used to sign in'),
            self::RecoveryCodesRegenerated => __('New recovery codes were generated'),
            self::TwoFactorFailures => __('Failed sign-in attempts on your account'),
            default => $this->describe(),
        };
    }

    public function lines(array $details = []): array
    {
        return match ($this) {
            self::TwoFactorEnabled => [__('Two-factor authentication was just enabled for your account.')],
            self::TwoFactorDisabled => [__('Two-factor authentication was just disabled for your account.')],
            self::RecoveryCodeUsed => [
                __('A two-factor recovery code was just used to sign in to your account.'),
                __('Recovery codes left: :count.', $details),
                ...($this->runsOutOfRecoveryCodes($details) ? [__("Generate new ones, so you don't lose access to your account.")] : []),
            ],
            self::RecoveryCodesRegenerated => [__('New two-factor recovery codes were just generated for your account. The previous ones no longer work.')],
            // The password was right: whoever tried knows it.
            self::TwoFactorFailures => [__('Someone entered the password of your account, but failed the two-factor verification :count times.', $details)],
            default => [],
        };
    }

    public function isSentByDefault(): bool
    {
        return $this->isSecurityEvent();
    }

    public function isCausedByTheApplication(): bool
    {
        return false;
    }

    public function isUndoneByResettingThePassword(): bool
    {
        return true;
    }

    public function action(array $details, Fortress $fortress): ?array
    {
        $url = $fortress->hasPlugin(TwoFactorPlugin::class) ? TwoFactorPlugin::for($fortress)->twoFactorSetupUrl() : null;

        return $this->runsOutOfRecoveryCodes($details) && $url !== null
            ? ['label' => __('Generate new recovery codes'), 'url' => $url]
            : null;
    }

    /**
     * @param  array<string, mixed>  $details
     */
    public function runsOutOfRecoveryCodes(array $details): bool
    {
        return $this === self::RecoveryCodeUsed && (int) ($details['count'] ?? 0) <= self::LOW_RECOVERY_CODES;
    }
}

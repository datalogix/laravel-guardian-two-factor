<?php

namespace Datalogix\GuardianTwoFactor\Enums;

use Datalogix\Guardian\Contracts\SecurityEventType;
use Datalogix\Guardian\Enums\Concerns\HasSecurityEventDefaults;
use Datalogix\Guardian\Fortress;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;

enum TwoFactorAccountEvent: string implements SecurityEventType
{
    use HasSecurityEventDefaults;

    /**
     * With this many recovery codes left or fewer, the mail asks for new ones.
     */
    public const LOW_RECOVERY_CODES = 2;

    case TwoFactorChallengeFailed = 'two_factor_challenge_failed';

    case TwoFactorEnabled = 'two_factor_enabled';

    case TwoFactorDisabled = 'two_factor_disabled';

    /**
     * With the numbers masked, `from` (none when the old one was not kept) and `to`.
     */
    case TwoFactorPhoneChanged = 'two_factor_phone_changed';

    case TwoFactorRecoveryCodeUsed = 'two_factor_recovery_code_used';

    case TwoFactorRecoveryCodesRegenerated = 'two_factor_recovery_codes_regenerated';

    case TwoFactorTrustedDeviceRevoked = 'two_factor_trusted_device_revoked';

    case AllTwoFactorTrustedDevicesRevoked = 'all_two_factor_trusted_devices_revoked';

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
            self::TwoFactorTrustedDeviceRevoked => __('A trusted device was revoked'),
            self::AllTwoFactorTrustedDevicesRevoked => __('Trusted devices were revoked'),
            self::TwoFactorPhoneChanged => isset($details['from'])
                ? __('Two-factor number changed from :from to :to', $details)
                : __('Two-factor number changed to :to', $details),
            default => $this->label(),
        };
    }

    public function isSecurityEvent(): bool
    {
        return ! in_array($this, [self::TwoFactorChallengeFailed, self::TwoFactorTrustedDeviceRevoked, self::AllTwoFactorTrustedDevicesRevoked], true);
    }

    public function label(): string
    {
        return match ($this) {
            self::TwoFactorEnabled => __('Two-factor authentication was enabled'),
            self::TwoFactorDisabled => __('Two-factor authentication was disabled'),
            self::TwoFactorPhoneChanged => __('The number for your two-factor codes was changed'),
            self::TwoFactorRecoveryCodeUsed => __('A recovery code was used to log in'),
            self::TwoFactorRecoveryCodesRegenerated => __('New recovery codes were generated'),
            self::TwoFactorFailures => __('Failed login attempts on your account'),
            default => $this->describe(),
        };
    }

    public function lines(array $details = []): array
    {
        return match ($this) {
            self::TwoFactorEnabled => [__('Two-factor authentication was just enabled for your account.')],
            self::TwoFactorDisabled => [__('Two-factor authentication was just disabled for your account.')],
            self::TwoFactorPhoneChanged => [isset($details['from'])
                ? __('The mobile number your two-factor codes go to was just changed from :from to :to.', $details)
                : __('The mobile number your two-factor codes go to was just changed to :to.', $details)],
            self::TwoFactorRecoveryCodeUsed => [
                __('A two-factor recovery code was just used to log in to your account.'),
                __('Recovery codes left: :count.', $details),
                ...($this->runsOutOfRecoveryCodes($details) ? [__("Generate new ones, so you don't lose access to your account.")] : []),
            ],
            self::TwoFactorRecoveryCodesRegenerated => [__('New two-factor recovery codes were just generated for your account. The previous ones no longer work.')],
            // The password was right: whoever tried knows it.
            self::TwoFactorFailures => [__('Someone entered the password of your account, but failed the two-factor verification :count times.', $details)],
            default => [],
        };
    }

    public function isRecoverableByPasswordReset(): bool
    {
        return true;
    }

    public function action(array $details, Fortress $fortress): ?array
    {
        $url = TwoFactorPlugin::tryFor($fortress)?->getTwoFactorSetupFeature()->getEmailUrl();

        return $this->runsOutOfRecoveryCodes($details) && $url !== null
            ? ['label' => __('Generate new recovery codes'), 'url' => $url]
            : null;
    }

    /**
     * @param  array<string, mixed>  $details
     */
    public function runsOutOfRecoveryCodes(array $details): bool
    {
        return $this === self::TwoFactorRecoveryCodeUsed && (int) ($details['count'] ?? 0) <= self::LOW_RECOVERY_CODES;
    }
}

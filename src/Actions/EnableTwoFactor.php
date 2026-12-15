<?php

namespace Datalogix\GuardianTwoFactor\Actions;

use Datalogix\Guardian\Actions\Concerns\HasRateLimiter;
use Datalogix\Guardian\Guardian;
use Datalogix\GuardianTwoFactor\Exceptions\TwoFactorPasswordConfirmationException;
use Datalogix\GuardianTwoFactor\Exceptions\TwoFactorSetupException;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TwoFactorSetupManager;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;

class EnableTwoFactor
{
    use HasRateLimiter;

    public function __construct(
        protected TwoFactorSetupManager $setupManager,
    ) {}

    /**
     * @param  array<string, mixed>  $data
     * @return list<string>
     */
    public function __invoke(object $user, array $data = []): array
    {
        if (Guardian::isAuthenticated() && ! Guardian::passwordWasRecentlyConfirmed()) {
            throw TwoFactorPasswordConfirmationException::requiredForEnablingTwoFactor();
        }

        return $this->throttleAction(
            fn (): array => $this->setupManager->enableFromPendingSetup(
                user: $user,
                code: (string) ($data['code'] ?? ''),
            ),
            fn (int $seconds): never => throw TwoFactorSetupException::rateLimited($seconds),
            $this->userKey($user),
            TwoFactorPlugin::get()->getTwoFactorSetupFeature()->getMaxAttempts(),
            includeIp: false,
            clearOnSuccess: true,
        );
    }

    /**
     * @return array<string, list<string>>
     */
    public static function rules(): array
    {
        return [
            'code' => ['required', 'string', 'regex:/^\d{6}$/'],
        ];
    }
}

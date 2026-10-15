<?php

namespace Datalogix\GuardianTwoFactor\Framework\Livewire\Pages;

use Datalogix\Guardian\Exceptions\PasswordConfirmationException;
use Datalogix\Guardian\Framework\Livewire\Pages\Page;
use Datalogix\Guardian\Guardian;
use Datalogix\Guardian\Response\Redirector;
use Datalogix\GuardianTwoFactor\Actions\DisableTwoFactor;
use Datalogix\GuardianTwoFactor\Actions\EnableTwoFactor;
use Datalogix\GuardianTwoFactor\Actions\PrepareTwoFactorSetup;
use Datalogix\GuardianTwoFactor\Actions\RegenerateTwoFactorRecoveryCodes;
use Datalogix\GuardianTwoFactor\Enums\TwoFactorMethod;
use Datalogix\GuardianTwoFactor\Exceptions\TwoFactorSetupException;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TwoFactorSetupContext;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TwoFactorUser;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Database\Eloquent\Model;
use Livewire\Attributes\Locked;

class TwoFactorSetup extends Page
{
    #[Locked]
    public ?TwoFactorMethod $method = null;

    #[Locked]
    public bool $enabled = false;

    #[Locked]
    public bool $secretUnreadable = false;

    public string $code = '';

    /**
     * Started setups by e-mail or SMS show no secret, so it does not tell them.
     */
    #[Locked]
    public bool $pending = false;

    #[Locked]
    public ?string $secret = null;

    #[Locked]
    public ?string $uri = null;

    #[Locked]
    public ?string $qrSvg = null;

    #[Locked]
    public bool $canDisable = false;

    #[Locked]
    public bool $canManageRecoveryCodes = false;

    #[Locked]
    public int $recoveryCodesCount = 0;

    #[Locked]
    public array $recoveryCodes = [];

    #[Locked]
    public array $trustedDevices = [];

    #[Locked]
    public bool $awaitingContinueAfterSetup = false;

    /**
     * The recovery codes are shown once, by the request that made them: kept in the snapshot,
     * every later request of the page would carry them back and forth.
     */
    public function hydrate(): void
    {
        $this->recoveryCodes = [];
    }

    public function mount(): void
    {
        if (! Guardian::isAuthenticated() && ! TwoFactorPlugin::get()->hasPendingTwoFactorSetup()) {
            Redirector::redirectToLogin();

            return;
        }

        $this->setup()->abortIfCannotAccess($this->setup()->user());

        $this->syncState();

        $this->method = $this->setup()->method();

        if (! $this->enabled) {
            $this->buildPendingSetupData();
        }
    }

    public function prepare()
    {
        $user = $this->setup()->authorizedUser();

        if (! $user || ! app(TwoFactorUser::class)->canStoreTwoFactorSecret($user)) {
            return;
        }

        try {
            $setup = app(PrepareTwoFactorSetup::class)($user, $this->method);
        } catch (PasswordConfirmationException $exception) {
            return $this->setup()->redirectToPasswordConfirmation($exception);
        } catch (TwoFactorSetupException $exception) {
            // Not under the code field: there is none until a setup is started, and the code is not what was refused.
            $this->notifyFailure($exception);

            return;
        }

        $this->showPendingSetup(TwoFactorMethod::from($setup['method']), $setup['secret'], $setup['uri'], $setup['qr_svg']);
        $this->code = '';
        $this->enabled = false;
    }

    public function enable()
    {
        return $this->forgettingSecrets(function () {
            $user = $this->setup()->authorizedUser();

            if (! $user) {
                return;
            }

            $wasPendingSetup = TwoFactorPlugin::get()->hasPendingTwoFactorSetup();

            $action = app(EnableTwoFactor::class);
            $data = $this->validate($action::rules());

            try {
                $this->recoveryCodes = $action($user, $data);
            } catch (PasswordConfirmationException $exception) {
                return $this->setup()->redirectToPasswordConfirmation($exception);
            }

            $this->recoveryCodesCount = count($this->recoveryCodes);

            $this->resetPendingSetupFields();
            $this->method = TwoFactorPlugin::get()->getTwoFactorMethod();

            $this->syncState();

            $this->awaitingContinueAfterSetup = $wasPendingSetup;
        }, 'code');
    }

    public function continueAfterSetup()
    {
        if (! Guardian::isAuthenticated()) {
            return Redirector::redirectToLogin();
        }

        if (! $this->awaitingContinueAfterSetup) {
            return;
        }

        return app(Guardian::getLoginFeature()->getResponse());
    }

    public function disable()
    {
        // Not while signing in: the pending sign-in proved only the first factor.
        $user = $this->setup()->authorizedUser(requireAuthenticated: true);

        if (! $user) {
            return;
        }

        try {
            app(DisableTwoFactor::class)($user);
        } catch (PasswordConfirmationException $exception) {
            return $this->setup()->redirectToPasswordConfirmation($exception);
        } catch (TwoFactorSetupException $exception) {
            $this->notifyFailure($exception);

            return;
        }

        $this->resetPendingSetupFields();
        $this->awaitingContinueAfterSetup = false;

        $this->syncState();
    }

    public function regenerateRecoveryCodes()
    {
        // Not while signing in: the pending sign-in proved only the first factor.
        $user = $this->setup()->authorizedUser(requireAuthenticated: true);

        if (! $user) {
            return;
        }

        try {
            $this->recoveryCodes = app(RegenerateTwoFactorRecoveryCodes::class)($user);
        } catch (PasswordConfirmationException $exception) {
            return $this->setup()->redirectToPasswordConfirmation($exception);
        } catch (TwoFactorSetupException $exception) {
            $this->notifyFailure($exception);

            return;
        }

        $this->recoveryCodesCount = count($this->recoveryCodes);
    }

    public function revokeTrustedDevice(int $deviceId): void
    {
        $user = $this->setup()->authorizedUser(requireAuthenticated: true);

        if (! $user instanceof Model) {
            return;
        }

        TwoFactorPlugin::get()->revokeTrustedTwoFactorDevice($user, $deviceId);

        $this->syncTrustedDevices();
    }

    public function revokeAllTrustedDevices(): void
    {
        $user = $this->setup()->authorizedUser(requireAuthenticated: true);

        if (! $user instanceof Model) {
            return;
        }

        TwoFactorPlugin::get()->revokeAllTrustedTwoFactorDevices($user);
        TwoFactorPlugin::get()->forgetRememberedTwoFactorDevice();

        $this->syncTrustedDevices();
    }

    protected function setup(): TwoFactorSetupContext
    {
        return app(TwoFactorSetupContext::class);
    }

    protected function syncState(): void
    {
        $summary = $this->setup()->summary($this->setup()->user());

        $this->enabled = $summary['enabled'];
        $this->secretUnreadable = $summary['secretUnreadable'];
        $this->canDisable = $summary['canDisable'];

        if (! $this->enabled || $this->secretUnreadable) {
            $this->resetTwoFactorRecoveryState();

            return;
        }

        $this->canManageRecoveryCodes = $summary['canManageRecoveryCodes'];

        if ($this->canManageRecoveryCodes) {
            $this->recoveryCodesCount = $summary['recoveryCodesCount'];
        }

        $this->trustedDevices = $summary['trustedDevices'];
    }

    protected function resetTwoFactorRecoveryState(): void
    {
        $this->recoveryCodes = [];
        $this->recoveryCodesCount = 0;
        $this->canManageRecoveryCodes = false;
        $this->trustedDevices = [];
    }

    protected function syncTrustedDevices(): void
    {
        $this->trustedDevices = $this->setup()->trustedDevices();
    }

    protected function buildPendingSetupData(): void
    {
        $pending = $this->setup()->pendingSetup($this->setup()->user());

        if ($pending === null) {
            return;
        }

        $this->showPendingSetup($pending['method'], $pending['secret'], $pending['uri'], $pending['qrSvg']);
    }

    /**
     * The secret, its URI and QR code are for an authenticator app: the code of an e-mail or SMS comes by itself.
     */
    protected function showPendingSetup(TwoFactorMethod $method, string $secret, ?string $uri, ?string $qrSvg): void
    {
        $forApp = ! $method->requiresDelivery();

        $this->method = $method;
        $this->pending = true;
        $this->secret = $forApp ? $secret : null;
        $this->uri = $forApp ? $uri : null;
        $this->qrSvg = $forApp ? $qrSvg : null;
    }

    protected function resetPendingSetupFields(): void
    {
        $this->pending = false;
        $this->secret = null;
        $this->uri = null;
        $this->qrSvg = null;
        $this->code = '';
    }
}

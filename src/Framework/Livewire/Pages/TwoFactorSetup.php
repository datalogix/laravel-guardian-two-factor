<?php

namespace Datalogix\GuardianTwoFactor\Framework\Livewire\Pages;

use Datalogix\Guardian\Exceptions\PasswordConfirmationException;
use Datalogix\Guardian\Framework\Livewire\Pages\Page;
use Datalogix\Guardian\Guardian;
use Datalogix\Guardian\Support\Flow\PostAuthenticationFlowResult;
use Datalogix\Guardian\Support\Routing\Redirector;
use Datalogix\GuardianTwoFactor\Actions\DisableTwoFactor;
use Datalogix\GuardianTwoFactor\Actions\EnableTwoFactor;
use Datalogix\GuardianTwoFactor\Actions\PrepareTwoFactorSetup;
use Datalogix\GuardianTwoFactor\Actions\RegenerateTwoFactorRecoveryCodes;
use Datalogix\GuardianTwoFactor\Enums\TwoFactorMethod;
use Datalogix\GuardianTwoFactor\Exceptions\TwoFactorDeliveryException;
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
     * The number an SMS setup sends its code to: null when the field is emptied.
     */
    public ?string $phone = null;

    #[Locked]
    public bool $asksForPhone = false;

    /**
     * The number SMS codes go to, while two-factor by SMS is on.
     */
    #[Locked]
    public ?string $maskedPhone = null;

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

    /** @var list<string> */
    #[Locked]
    public array $recoveryCodes = [];

    /** @var array<int, array<string, mixed>> */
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

        $this->awaitingContinueAfterSetup = TwoFactorPlugin::get()->hasFinishedPendingTwoFactorSetup();
        $this->method = $this->setup()->method();
        $this->phone = $this->setup()->phoneToFill($this->setup()->user());

        // Also while it is on: changing the number of SMS is a setup too.
        $this->buildPendingSetupData();
    }

    /**
     * @return mixed
     */
    public function prepare()
    {
        $user = $this->setup()->authorizedUser();

        if (! $user || ! app(TwoFactorUser::class)->canStoreTwoFactorSecret($user)) {
            return;
        }

        try {
            $setup = app(PrepareTwoFactorSetup::class)($user, $this->method, $this->asksForPhone ? (string) $this->phone : null);
        } catch (PasswordConfirmationException $exception) {
            return $this->setup()->redirectToPasswordConfirmation($exception);
        } catch (TwoFactorSetupException|TwoFactorDeliveryException $exception) {
            $this->showSetupFailure($exception);

            return;
        }

        $this->showPendingSetup(TwoFactorMethod::from($setup['method']), $setup['secret'], $setup['uri'], $setup['qr_svg']);
        $this->code = '';
        $this->enabled = false;
    }

    /**
     * A new SMS setup for another number, which takes the place of the one confirmed once its code is.
     *
     * @return mixed
     */
    public function changePhone()
    {
        $user = $this->setup()->authorizedUser(requireAuthenticated: true);

        if (! $user || $this->maskedPhone === null) {
            return;
        }

        try {
            $setup = app(PrepareTwoFactorSetup::class)($user, TwoFactorMethod::Sms, (string) $this->phone);
        } catch (PasswordConfirmationException $exception) {
            return $this->setup()->redirectToPasswordConfirmation($exception);
        } catch (TwoFactorSetupException|TwoFactorDeliveryException $exception) {
            $this->showSetupFailure($exception);

            return;
        }

        $this->showPendingSetup(TwoFactorMethod::from($setup['method']), $setup['secret'], $setup['uri'], $setup['qr_svg']);
        $this->code = '';
    }

    /**
     * @return mixed
     */
    public function enable()
    {
        return $this->forgettingSecrets(function () {
            $user = $this->setup()->authorizedUser();

            if (! $user) {
                return;
            }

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

            $this->awaitingContinueAfterSetup = TwoFactorPlugin::get()->hasFinishedPendingTwoFactorSetup();
        }, 'code');
    }

    /**
     * @return mixed
     */
    public function continueAfterSetup()
    {
        if (! $this->awaitingContinueAfterSetup) {
            return;
        }

        $result = TwoFactorPlugin::get()->completePendingTwoFactorSetupLogin();

        return $result instanceof PostAuthenticationFlowResult
            ? $result->toResponse(Guardian::getLoginFeature()->getResponse())
            : Redirector::redirectToLogin();
    }

    /**
     * @return mixed
     */
    public function disable()
    {
        // Not while logging in: the pending login proved only the first factor.
        $user = $this->setup()->authorizedUser(requireAuthenticated: true);

        if (! $user) {
            return;
        }

        try {
            app(DisableTwoFactor::class)($user);
        } catch (PasswordConfirmationException $exception) {
            return $this->setup()->redirectToPasswordConfirmation($exception);
        } catch (TwoFactorSetupException $exception) {
            $this->flashFailure($exception);

            return;
        }

        $this->resetPendingSetupFields();

        $this->syncState();
    }

    /**
     * @return mixed
     */
    public function regenerateRecoveryCodes()
    {
        // Not while logging in: the pending login proved only the first factor.
        $user = $this->setup()->authorizedUser(requireAuthenticated: true);

        if (! $user) {
            return;
        }

        try {
            $this->recoveryCodes = app(RegenerateTwoFactorRecoveryCodes::class)($user);
        } catch (PasswordConfirmationException $exception) {
            return $this->setup()->redirectToPasswordConfirmation($exception);
        } catch (TwoFactorSetupException $exception) {
            $this->flashFailure($exception);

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
        $this->maskedPhone = $this->setup()->maskedPhone($this->setup()->user());
        $this->asksForPhone = TwoFactorPlugin::get()->asksForTwoFactorPhone() && $this->setup()->method() === TwoFactorMethod::Sms;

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

    /**
     * Under its field for the number; otherwise not under the code field: there is none until a setup is started.
     */
    protected function showSetupFailure(TwoFactorSetupException|TwoFactorDeliveryException $exception): void
    {
        // A code that could not be sent leaves no setup.
        if ($exception instanceof TwoFactorDeliveryException) {
            $this->resetPendingSetupFields();
        }

        array_key_exists('phone', $exception->errors()) ? throw $exception : $this->flashFailure($exception);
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

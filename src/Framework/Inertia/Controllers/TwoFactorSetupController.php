<?php

namespace Datalogix\GuardianTwoFactor\Framework\Inertia\Controllers;

use Datalogix\Guardian\Exceptions\PasswordConfirmationException;
use Datalogix\Guardian\Framework\Inertia\Controllers\PageController;
use Datalogix\Guardian\Guardian;
use Datalogix\Guardian\Response\Redirector;
use Datalogix\GuardianTwoFactor\Actions\DisableTwoFactor;
use Datalogix\GuardianTwoFactor\Actions\EnableTwoFactor;
use Datalogix\GuardianTwoFactor\Actions\PrepareTwoFactorSetup;
use Datalogix\GuardianTwoFactor\Actions\RegenerateTwoFactorRecoveryCodes;
use Datalogix\GuardianTwoFactor\Http\Middleware\EnsureTwoFactorSetupAccess;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TwoFactorSetupContext;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TwoFactorUser;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Http\Request;

class TwoFactorSetupController extends PageController
{
    public const RECOVERY_CODES_FLASH = 'guardian.two_factor_setup.recovery_codes';

    protected static function page(): string
    {
        return 'two-factor-setup';
    }

    public static function endpoints(): array
    {
        return [
            'prepare' => ['post', '/prepare', 'prepare'],
            'enable' => ['post', '/enable', 'enable'],
            'continue' => ['post', '/continue', 'continueAfterSetup'],
            'disable' => ['delete', '', 'disable'],
            'recovery-codes' => ['post', '/recovery-codes', 'regenerateRecoveryCodes'],
            'trusted-devices.destroy-all' => ['delete', '/trusted-devices', 'revokeAllTrustedDevices'],
            'trusted-devices.destroy' => ['delete', '/trusted-devices/{device}', 'revokeTrustedDevice', ['device' => '[0-9]+']],
        ];
    }

    public function __invoke(Request $request)
    {
        if (! Guardian::isAuthenticated() && ! TwoFactorPlugin::get()->hasPendingTwoFactorSetup()) {
            return Redirector::redirectToLogin();
        }

        $this->setup()->abortIfCannotAccess($this->setup()->user());

        return $this->render($request);
    }

    protected function props(Request $request): array
    {
        $user = $this->setup()->user();
        $state = $this->setup()->summary($user);
        $pending = $state['enabled'] ? null : $this->setup()->pendingSetup($user);
        // The secret, its URI and QR code are for an authenticator app: the code of an e-mail or SMS comes by itself.
        $forApp = $pending !== null && ! $pending['method']->requiresDelivery();

        return [
            'signedIn' => Guardian::isAuthenticated(),
            'enabled' => $state['enabled'],
            'secretUnreadable' => $state['secretUnreadable'],
            'canDisable' => $state['canDisable'],
            'method' => ($pending['method'] ?? $this->setup()->method())->value,
            'pending' => $pending !== null,
            'secret' => $forApp ? $pending['secret'] : null,
            'uri' => $forApp ? $pending['uri'] : null,
            'qrSvg' => $forApp ? $pending['qrSvg'] : null,
            'canManageRecoveryCodes' => $state['canManageRecoveryCodes'],
            'recoveryCodesCount' => $state['recoveryCodesCount'],
            'recoveryCodes' => session(self::RECOVERY_CODES_FLASH) ?? [],
            'trustedDevices' => $this->trustedDevices($state['trustedDevices']),
            'awaitingContinueAfterSetup' => $this->awaitingContinue(),
        ];
    }

    public function prepare()
    {
        $user = $this->setup()->authorizedUser();

        if (! $user || ! app(TwoFactorUser::class)->canStoreTwoFactorSecret($user)) {
            return back();
        }

        try {
            app(PrepareTwoFactorSetup::class)($user, $this->setup()->method());
        } catch (PasswordConfirmationException $exception) {
            return $this->setup()->redirectToPasswordConfirmation($exception);
        }

        return back();
    }

    public function enable(Request $request)
    {
        $user = $this->setup()->authorizedUser();

        if (! $user) {
            return back();
        }

        $wasPendingSetup = TwoFactorPlugin::get()->hasPendingTwoFactorSetup();

        $action = app(EnableTwoFactor::class);
        $data = $request->validate($action::rules());

        try {
            $recoveryCodes = $action($user, $data);
        } catch (PasswordConfirmationException $exception) {
            return $this->setup()->redirectToPasswordConfirmation($exception);
        }

        session()->flash(self::RECOVERY_CODES_FLASH, $recoveryCodes);

        if ($wasPendingSetup) {
            session()->flash(EnsureTwoFactorSetupAccess::AWAITING_CONTINUE, true);
        }

        return back();
    }

    public function continueAfterSetup(Request $request)
    {
        if (! Guardian::isAuthenticated()) {
            return Redirector::redirectToLogin();
        }

        if (! session()->pull(EnsureTwoFactorSetupAccess::AWAITING_CONTINUE, false)) {
            return back();
        }

        return $this->respond(app(Guardian::getLoginFeature()->getResponse()), $request);
    }

    public function disable()
    {
        // Not while signing in: the pending sign-in proved only the first factor.
        $user = $this->setup()->authorizedUser(requireAuthenticated: true);

        if (! $user) {
            return back();
        }

        try {
            app(DisableTwoFactor::class)($user);
        } catch (PasswordConfirmationException $exception) {
            return $this->setup()->redirectToPasswordConfirmation($exception);
        }

        session()->forget(EnsureTwoFactorSetupAccess::AWAITING_CONTINUE);

        return back();
    }

    public function regenerateRecoveryCodes()
    {
        // Not while signing in: the pending sign-in proved only the first factor.
        $user = $this->setup()->authorizedUser(requireAuthenticated: true);

        if (! $user) {
            return back();
        }

        try {
            $recoveryCodes = app(RegenerateTwoFactorRecoveryCodes::class)($user);
        } catch (PasswordConfirmationException $exception) {
            return $this->setup()->redirectToPasswordConfirmation($exception);
        }

        session()->flash(self::RECOVERY_CODES_FLASH, $recoveryCodes);

        return back();
    }

    public function revokeTrustedDevice(int $device)
    {
        $user = $this->setup()->authorizedUser(requireAuthenticated: true);

        if ($user instanceof Model) {
            TwoFactorPlugin::get()->revokeTrustedTwoFactorDevice($user, $device);
        }

        return back();
    }

    public function revokeAllTrustedDevices()
    {
        $user = $this->setup()->authorizedUser(requireAuthenticated: true);

        if ($user instanceof Model) {
            TwoFactorPlugin::get()->revokeAllTrustedTwoFactorDevices($user);
            TwoFactorPlugin::get()->forgetRememberedTwoFactorDevice();
        }

        return back();
    }

    protected function setup(): TwoFactorSetupContext
    {
        return app(TwoFactorSetupContext::class);
    }

    /**
     * Kept while the page is reloaded, until continuing; leaving the page without continuing drops it,
     * so a later visit offers the usual actions.
     */
    protected function awaitingContinue(): bool
    {
        if (! session()->has(EnsureTwoFactorSetupAccess::AWAITING_CONTINUE)) {
            return false;
        }

        session()->keep([EnsureTwoFactorSetupAccess::AWAITING_CONTINUE]);

        return true;
    }

    protected function trustedDevices(array $devices): array
    {
        $feature = $this->feature();

        return array_map(fn (array $device) => [
            ...$device,
            'revokeUrl' => $feature->getEndpointUrl('trusted-devices.destroy', ['device' => $device['id']]),
        ], $devices);
    }
}

<?php

namespace Datalogix\GuardianTwoFactor\Framework\Inertia\Controllers;

use Datalogix\Guardian\Exceptions\PasswordConfirmationException;
use Datalogix\Guardian\Framework\Inertia\Controllers\PageController;
use Datalogix\Guardian\Guardian;
use Datalogix\Guardian\Support\Flow\PostAuthenticationFlowResult;
use Datalogix\Guardian\Support\Routing\Redirector;
use Datalogix\GuardianTwoFactor\Actions\DisableTwoFactor;
use Datalogix\GuardianTwoFactor\Actions\EnableTwoFactor;
use Datalogix\GuardianTwoFactor\Actions\PrepareTwoFactorSetup;
use Datalogix\GuardianTwoFactor\Actions\RegenerateTwoFactorRecoveryCodes;
use Datalogix\GuardianTwoFactor\Enums\TwoFactorMethod;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TwoFactorSetupContext;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TwoFactorUser;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Contracts\Encryption\DecryptException;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Crypt;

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
            'phone' => ['post', '/phone', 'changePhone'],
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
        // Also while it is on: changing the number of SMS is a setup too.
        $pending = $this->setup()->pendingSetup($user);
        // The secret, its URI and QR code are for an authenticator app: the code of an e-mail or SMS comes by itself.
        $forApp = $pending !== null && ! $pending['method']->requiresDelivery();

        return [
            'authenticated' => Guardian::isAuthenticated(),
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
            'recoveryCodes' => $this->flashedRecoveryCodes(),
            'trustedDevices' => $this->trustedDevices($state['trustedDevices']),
            'asksForPhone' => TwoFactorPlugin::get()->asksForTwoFactorPhone() && $this->setup()->method() === TwoFactorMethod::Sms,
            'phone' => $this->setup()->phoneToFill($user),
            'maskedPhone' => $this->setup()->maskedPhone($user),
            'awaitingContinueAfterSetup' => TwoFactorPlugin::get()->hasFinishedPendingTwoFactorSetup(),
        ];
    }

    /**
     * @return mixed
     */
    public function prepare(Request $request)
    {
        $user = $this->setup()->authorizedUser();

        if (! $user || ! app(TwoFactorUser::class)->canStoreTwoFactorSecret($user)) {
            return back();
        }

        try {
            app(PrepareTwoFactorSetup::class)($user, $this->setup()->method(), $request->has('phone') ? (string) $request->input('phone') : null);
        } catch (PasswordConfirmationException $exception) {
            return $this->setup()->redirectToPasswordConfirmation($exception);
        }

        return back();
    }

    /**
     * A new SMS setup for another number, which takes the place of the one confirmed once its code is.
     *
     * @return mixed
     */
    public function changePhone(Request $request)
    {
        $user = $this->setup()->authorizedUser(requireAuthenticated: true);

        if (! $user || $this->setup()->maskedPhone($user) === null) {
            return back();
        }

        try {
            app(PrepareTwoFactorSetup::class)($user, TwoFactorMethod::Sms, (string) $request->input('phone'));
        } catch (PasswordConfirmationException $exception) {
            return $this->setup()->redirectToPasswordConfirmation($exception);
        }

        return back();
    }

    /**
     * @return mixed
     */
    public function enable(Request $request)
    {
        $user = $this->setup()->authorizedUser();

        if (! $user) {
            return back();
        }

        $action = app(EnableTwoFactor::class);
        $data = $request->validate($action::rules());

        try {
            $recoveryCodes = $action($user, $data);
        } catch (PasswordConfirmationException $exception) {
            return $this->setup()->redirectToPasswordConfirmation($exception);
        }

        $this->flashRecoveryCodes($recoveryCodes);

        return back();
    }

    /**
     * @return mixed
     */
    public function continueAfterSetup(Request $request)
    {
        $result = TwoFactorPlugin::get()->completePendingTwoFactorSetupLogin();

        if (! $result instanceof PostAuthenticationFlowResult) {
            return Guardian::isAuthenticated() ? back() : Redirector::redirectToLogin();
        }

        return $this->respond($result->toResponse(Guardian::getLoginFeature()->getResponse()), $request);
    }

    /**
     * @return mixed
     */
    public function disable()
    {
        // Not while logging in: the pending login proved only the first factor.
        $user = $this->setup()->authorizedUser(requireAuthenticated: true);

        if (! $user) {
            return back();
        }

        try {
            app(DisableTwoFactor::class)($user);
        } catch (PasswordConfirmationException $exception) {
            return $this->setup()->redirectToPasswordConfirmation($exception);
        }

        return back();
    }

    /**
     * @return mixed
     */
    public function regenerateRecoveryCodes()
    {
        // Not while logging in: the pending login proved only the first factor.
        $user = $this->setup()->authorizedUser(requireAuthenticated: true);

        if (! $user) {
            return back();
        }

        try {
            $recoveryCodes = app(RegenerateTwoFactorRecoveryCodes::class)($user);
        } catch (PasswordConfirmationException $exception) {
            return $this->setup()->redirectToPasswordConfirmation($exception);
        }

        $this->flashRecoveryCodes($recoveryCodes);

        return back();
    }

    /**
     * @return mixed
     */
    public function revokeTrustedDevice(int $device)
    {
        $user = $this->setup()->authorizedUser(requireAuthenticated: true);

        if ($user instanceof Model) {
            TwoFactorPlugin::get()->revokeTrustedTwoFactorDevice($user, $device);
        }

        return back();
    }

    /**
     * @return mixed
     */
    public function revokeAllTrustedDevices()
    {
        $user = $this->setup()->authorizedUser(requireAuthenticated: true);

        if ($user instanceof Model) {
            TwoFactorPlugin::get()->revokeAllTrustedTwoFactorDevices($user);
            TwoFactorPlugin::get()->forgetRememberedTwoFactorDevice();
        }

        return back();
    }

    /**
     * Encrypted: the session store may not be, and the codes stay in it until the next request.
     *
     * @param  list<string>  $recoveryCodes
     */
    protected function flashRecoveryCodes(array $recoveryCodes): void
    {
        session()->flash(self::RECOVERY_CODES_FLASH, Crypt::encryptString((string) json_encode($recoveryCodes)));
    }

    /**
     * None when they can't be decrypted: the user makes new ones.
     *
     * @return list<string>
     */
    protected function flashedRecoveryCodes(): array
    {
        $flashed = session(self::RECOVERY_CODES_FLASH);

        if (! is_string($flashed)) {
            return [];
        }

        try {
            $recoveryCodes = json_decode(Crypt::decryptString($flashed), true);
        } catch (DecryptException) {
            return [];
        }

        return is_array($recoveryCodes) ? array_values(array_filter($recoveryCodes, is_string(...))) : [];
    }

    protected function setup(): TwoFactorSetupContext
    {
        return app(TwoFactorSetupContext::class);
    }

    /**
     * @param  array<int, array<string, mixed>>  $devices
     * @return array<int, array<string, mixed>>
     */
    protected function trustedDevices(array $devices): array
    {
        $feature = $this->feature();

        return array_map(fn (array $device): array => [
            ...$device,
            'revokeUrl' => $feature->getEndpointUrl('trusted-devices.destroy', ['device' => $device['id']]),
        ], $devices);
    }
}

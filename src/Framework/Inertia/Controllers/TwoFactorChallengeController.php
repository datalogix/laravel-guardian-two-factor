<?php

namespace Datalogix\GuardianTwoFactor\Framework\Inertia\Controllers;

use Datalogix\Guardian\Framework\Inertia\Controllers\PageController;
use Datalogix\Guardian\Guardian;
use Datalogix\Guardian\Response\Redirector;
use Datalogix\GuardianTwoFactor\Actions\ConfirmTwoFactorChallenge as ConfirmTwoFactorChallengeAction;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Http\Request;

class TwoFactorChallengeController extends PageController
{
    protected static function page(): string
    {
        return 'two-factor-challenge';
    }

    public static function endpoints(): array
    {
        return [
            'submit' => ['post', '', 'submit'],
            'resend' => ['post', '/resend', 'resend'],
        ];
    }

    public function __invoke(Request $request)
    {
        if (! TwoFactorPlugin::get()->hasPendingTwoFactorChallenge()) {
            return Redirector::redirectToLogin();
        }

        return $this->render($request);
    }

    protected function props(Request $request): array
    {
        return [
            'method' => TwoFactorPlugin::get()->getPendingTwoFactorChallengeMethod()->value,
            'canRememberDevice' => TwoFactorPlugin::get()->shouldRememberTwoFactorDevice(),
            'rememberDeviceDays' => TwoFactorPlugin::get()->getTwoFactorRememberForDays(),
        ];
    }

    public function submit(Request $request)
    {
        $action = app(ConfirmTwoFactorChallengeAction::class);
        $data = $request->validate($action::rules());

        $result = $action($data);

        return $this->respond(
            Guardian::respondToAuthenticationFlow($result, Guardian::getLoginFeature()->getResponse()),
            $request,
        );
    }

    public function resend()
    {
        TwoFactorPlugin::get()->resendPendingTwoFactorChallengeCode();

        return back();
    }
}

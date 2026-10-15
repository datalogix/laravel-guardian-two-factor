<?php

namespace Datalogix\GuardianTwoFactor\Http\Responses;

use Datalogix\Guardian\Response\Redirector;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Contracts\Support\Responsable;

class TwoFactorChallengeResponse implements Responsable
{
    public function toResponse($request)
    {
        return Redirector::redirect(TwoFactorPlugin::get()->twoFactorChallengeUrl(), false);
    }
}

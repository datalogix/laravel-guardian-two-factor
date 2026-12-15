<?php

namespace Datalogix\GuardianTwoFactor\Http\Responses;

use Datalogix\Guardian\Support\Routing\Redirector;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Contracts\Support\Responsable;

class TwoFactorChallengeResponse implements Responsable
{
    public function toResponse($request)
    {
        return Redirector::redirect(TwoFactorPlugin::get()->getTwoFactorChallengeUrl(), false);
    }
}

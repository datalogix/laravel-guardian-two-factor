<?php

namespace Datalogix\GuardianTwoFactor\Http\Middleware;

use Closure;
use Datalogix\Guardian\Guardian;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Redirect;
use Symfony\Component\HttpFoundation\Response;

/**
 * Required two-factor for a session that never went through logging in since, like one a "remember me"
 * cookie logged back in, or one already open when it became required.
 */
class RedirectIfTwoFactorSetupRequired
{
    public function handle(Request $request, Closure $next): Response
    {
        if (! TwoFactorPlugin::get()->requiresTwoFactorSetup(Guardian::user())) {
            return $next($request);
        }

        if ($request->expectsJson()) {
            abort(403, __('You must set up two-factor authentication before continuing.'));
        }

        // Kept as the intended URL, where the user goes after setting it up.
        return Redirect::guest(TwoFactorPlugin::get()->getTwoFactorSetupUrl());
    }
}

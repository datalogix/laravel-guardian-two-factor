<?php

namespace Datalogix\GuardianTwoFactor\Http\Middleware;

use Closure;
use Datalogix\Guardian\Guardian;
use Datalogix\GuardianPluginKit\Http\Middleware\EnsurePendingAuthStepAccess;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\PendingTwoFactorSetupStep;
use Illuminate\Http\Request;
use Illuminate\Pipeline\Pipeline;
use Illuminate\Routing\Router;
use Symfony\Component\HttpFoundation\Response;

/**
 * The route also serves a user still signing in, so it cannot carry the middleware
 * of the authenticated routes: a signed in user goes through it here.
 */
class EnsureTwoFactorSetupAccess extends EnsurePendingAuthStepAccess
{
    /**
     * Set by a page that finished the setup while signing in and shows the recovery codes in a later
     * request: until the user continues, the e-mail verification and password change do not take over.
     */
    public const AWAITING_CONTINUE = 'guardian.two_factor_setup.awaiting_continue';

    public function __construct(PendingTwoFactorSetupStep $step)
    {
        parent::__construct($step);
    }

    public function handle(Request $request, Closure $next): Response
    {
        if (! Guardian::isAuthenticated()) {
            return parent::handle($request, $next);
        }

        // Not the one sending here: this is the page that sets it up.
        $middleware = $request->hasSession() && $request->session()->has(self::AWAITING_CONTINUE)
            ? Guardian::getAuthMiddleware()
            : array_diff(Guardian::getAuthenticatedRouteMiddleware(), [RedirectIfTwoFactorSetupRequired::class]);

        return app(Pipeline::class)
            ->send($request)
            ->through(app(Router::class)->resolveMiddleware($middleware))
            ->then(fn (Request $request) => parent::handle($request, $next));
    }
}

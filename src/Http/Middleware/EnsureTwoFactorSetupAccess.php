<?php

namespace Datalogix\GuardianTwoFactor\Http\Middleware;

use Closure;
use Datalogix\Guardian\Guardian;
use Datalogix\Guardian\Http\Middleware\EnsurePendingAuthenticationStep;
use Illuminate\Http\Request;
use Illuminate\Pipeline\Pipeline;
use Illuminate\Routing\Router;
use Symfony\Component\HttpFoundation\Response;

/**
 * The route also serves a user still logging in, so it cannot carry the middleware
 * of the authenticated routes: a logged-in user goes through it here.
 */
class EnsureTwoFactorSetupAccess extends EnsurePendingAuthenticationStep
{
    protected function stepName(): string
    {
        return 'two-factor-setup';
    }

    public function handle(Request $request, Closure $next): Response
    {
        if (! Guardian::isAuthenticated()) {
            return parent::handle($request, $next);
        }

        // Not the requirement and middleware sending here, as this is the page that sets it up: the others, like a
        // verified e-mail, still come first.
        $middleware = array_diff(Guardian::getAuthenticatedMiddleware(allowing: ['two-factor-setup']), [RedirectIfTwoFactorSetupRequired::class]);

        return app(Pipeline::class)
            ->send($request)
            ->through(app(Router::class)->resolveMiddleware($middleware))
            ->then(fn (Request $request): Response => parent::handle($request, $next));
    }
}

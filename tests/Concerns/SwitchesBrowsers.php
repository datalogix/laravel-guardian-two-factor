<?php

namespace Datalogix\GuardianTwoFactor\Tests\Concerns;

use Datalogix\Guardian\Guardian;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Hash;

/**
 * For the tests of the other browsers logged out when two-factor changes: the owner in one browser, others in theirs.
 */
trait SwitchesBrowsers
{
    protected function user()
    {
        return $this->createUser(['password' => Hash::make('secret123')]);
    }

    protected function asTheOwner($user): void
    {
        $this->newBrowser();
        Guardian::auth()->login($user->fresh());
        Guardian::markPasswordConfirmed();
    }

    protected function newBrowser(array $session = []): void
    {
        Auth::forgetGuards();
        session()->flush();
        session()->put($session);
    }

    protected function visitAProtectedPage(array $cookies = [])
    {
        Auth::forgetGuards();

        return $this->withCookies($cookies)->get(Guardian::getConfirmPasswordFeature()->getUrl());
    }
}

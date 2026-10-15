<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\Framework\Inertia;

use Datalogix\Guardian\Fortress;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Support\Facades\Hash;
use PHPUnit\Framework\Attributes\Group;
use PragmaRX\Google2FA\Google2FA;

#[Group('inertia')]
class TwoFactorSetupAccessTest extends InertiaTestCase
{
    protected function fortresses(): array
    {
        return [Fortress::make()->inertia()->basic()->emailVerification(isRequired: true)->plugin(TwoFactorPlugin::make(requireSetupOnLogin: true))];
    }

    public function test_a_signed_in_user_goes_through_the_middleware_of_the_account_pages(): void
    {
        $this->actingAs($this->createUser(['email_verified_at' => null]));

        $this->inertiaGet('/two-factor/setup')->assertRedirect(url('/email-verification/prompt'));
    }

    public function test_the_recovery_codes_are_shown_before_the_e_mail_verification_takes_over(): void
    {
        $this->finishSetupWhileSigningIn();

        $page = $this->inertiaGet('/two-factor/setup');

        $this->assertPage($page, 'Guardian/TwoFactorSetup', ['awaitingContinueAfterSetup' => true]);
        $this->assertCount(8, $page->json('props.recoveryCodes'));

        $this->from('/two-factor/setup')->inertiaPost('/two-factor/setup/continue')
            ->assertRedirect(url('/email-verification/prompt'));
    }

    public function test_leaving_the_page_without_continuing_ends_the_continue_step(): void
    {
        $this->finishSetupWhileSigningIn();

        $this->assertPage($this->inertiaGet('/two-factor/setup'), 'Guardian/TwoFactorSetup', ['awaitingContinueAfterSetup' => true]);

        $this->get('/email-verification/prompt');

        $this->inertiaGet('/two-factor/setup')->assertRedirect(url('/email-verification/prompt'));
    }

    protected function finishSetupWhileSigningIn(): void
    {
        $this->createUser(['email' => 'setup@example.com', 'password' => Hash::make('secret123'), 'email_verified_at' => null]);

        $this->inertiaPost('/login', ['login' => 'setup@example.com', 'password' => 'secret123'])
            ->assertRedirect(url('/two-factor/setup'));

        $this->inertiaPost('/two-factor/setup/prepare')->assertRedirect();
        $secret = $this->inertiaGet('/two-factor/setup')->json('props.secret');

        $this->inertiaPost('/two-factor/setup/enable', ['code' => app(Google2FA::class)->getCurrentOtp($secret)])
            ->assertRedirect();
    }
}

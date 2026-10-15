<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\Framework\Livewire\Pages;

use Datalogix\Guardian\Actions\Login;
use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\Guardian\Support\AuthenticationFlowResult;
use Datalogix\GuardianPluginKit\Testing\Attributes\WithFortresses;
use Datalogix\GuardianTwoFactor\Framework\Livewire\Pages\TwoFactorSetup;
use Datalogix\GuardianTwoFactor\Tests\TestCase;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Support\Facades\Hash;
use Livewire\Livewire;
use PHPUnit\Framework\Attributes\Group;
use PragmaRX\Google2FA\Google2FA;

#[Group('livewire')]
class TwoFactorSetupForcedOnLoginTest extends TestCase
{
    protected function fortresses(): array
    {
        return [Fortress::make()->basic()->plugin(TwoFactorPlugin::make(requireSetupOnLogin: true))];
    }

    public function test_completing_forced_setup_and_continuing_authenticates_the_user(): void
    {
        $user = $this->createUser(['password' => Hash::make('secret123')]);

        $result = app(Login::class)(['login' => $user->email, 'password' => 'secret123']);
        $this->assertEquals(AuthenticationFlowResult::pending('two-factor-setup'), $result);
        $this->assertFalse(Guardian::isAuthenticated());

        $component = Livewire::test(TwoFactorSetup::class)->call('prepare');
        $code = app(Google2FA::class)->getCurrentOtp($component->get('secret'));

        $component->set('code', $code)->call('enable');
        $this->assertTrue($component->get('awaitingContinueAfterSetup'));

        $component->call('continueAfterSetup')->assertRedirect();

        $this->assertTrue(Guardian::isAuthenticated());
        $this->assertTrue(Guardian::user()->is($user->fresh()));
    }

    protected function withEmailVerification(): array
    {
        return [Fortress::make()->product()->default()->plugin(TwoFactorPlugin::make(requireSetupOnLogin: true))];
    }

    #[WithFortresses('withEmailVerification')]
    public function test_continuing_sends_an_unverified_user_to_the_verification_prompt(): void
    {
        $user = $this->createUser(['password' => Hash::make('secret123'), 'email_verified_at' => null]);

        app(Login::class)(['login' => $user->email, 'password' => 'secret123']);

        $component = Livewire::test(TwoFactorSetup::class)->call('prepare');
        $code = app(Google2FA::class)->getCurrentOtp($component->get('secret'));

        $component->set('code', $code)->call('enable');

        $component->call('continueAfterSetup')->assertRedirect(url('/email-verification/prompt'));
    }

    public function test_continue_after_setup_is_a_no_op_when_not_awaiting(): void
    {
        $this->actingAs($this->createUser());
        Guardian::markPasswordConfirmed();

        Livewire::test(TwoFactorSetup::class)->call('continueAfterSetup')->assertNoRedirect();
    }

    public function test_a_guest_is_sent_to_the_login_and_keeps_the_page_asked_for_before(): void
    {
        session(['url.intended' => url('/somewhere')]);

        Livewire::test(TwoFactorSetup::class)->assertRedirect(url('/login'));

        $this->assertSame(url('/somewhere'), session('url.intended'));

    }
}

<?php

namespace Datalogix\GuardianTwoFactor\Tests\Tallkit;

use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\GuardianPluginKit\Testing\Fixtures\User;
use Datalogix\GuardianTwoFactor\Actions\EnableTwoFactor;
use Datalogix\GuardianTwoFactor\Actions\PrepareTwoFactorSetup;
use Datalogix\GuardianTwoFactor\Framework\Livewire\Pages\TwoFactorSetup;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Support\Facades\Notification;
use Livewire\Livewire;
use PHPUnit\Framework\Attributes\Group;
use PragmaRX\Google2FA\Google2FA;

#[Group('tallkit')]
class AccountPagesTest extends TallkitTestCase
{
    protected function fortresses(): array
    {
        return [
            Fortress::make()->product()->default()
                ->emailVerification(isRequired: false)
                ->plugin(TwoFactorPlugin::make(rememberOnDevice: true)),
        ];
    }

    protected function setUp(): void
    {
        parent::setUp();

        Notification::fake();
    }

    protected function signIn(array $attributes = []): User
    {
        $user = $this->createUser(['email' => 'me@example.com', 'email_verified_at' => now(), ...$attributes]);
        $this->actingAs($user);

        return $user;
    }

    public function test_two_factor_setup_from_disabled_to_enabled(): void
    {
        $user = $this->signIn();
        Guardian::markPasswordConfirmed();

        $this->assertRendersInBothLanguages(fn () => $this->get('/two-factor/setup'), [
            'Two-factor authentication is disabled.',
            'Generate setup secret',
        ]);

        $page = Livewire::test(TwoFactorSetup::class)->call('prepare')
            ->assertSee(__('Secret'))
            ->assertSee(__('OTPAuth URI'))
            ->assertSee(__('Copy URI'));

        $page->set('code', app(Google2FA::class)->getCurrentOtp($page->get('secret')))
            ->call('enable')
            ->assertSee(__('Two-factor authentication is enabled for your account.'))
            ->assertSee(__('Recovery codes (store them safely):'))
            ->assertSee(__('Regenerate recovery codes'));
    }

    public function test_two_factor_challenge(): void
    {
        $user = $this->signIn();
        Guardian::markPasswordConfirmed();
        $setup = app(PrepareTwoFactorSetup::class)($user);
        app(EnableTwoFactor::class)($user, ['code' => app(Google2FA::class)->getCurrentOtp($setup['secret'])]);
        $this->app['auth']->guard()->logout();
        TwoFactorPlugin::get()->startTwoFactorChallenge($user->fresh());

        $this->assertRendersInBothLanguages(fn () => $this->get('/two-factor/challenge'), [
            'Two-factor authentication',
            'Verification code',
            'Continue',
            ['Remember this device for :days days', ['days' => 30]],
        ]);
    }
}

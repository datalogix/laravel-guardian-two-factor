<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\Framework\Livewire\Pages;

use Datalogix\Guardian\Actions\Login;
use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\GuardianPluginKit\Testing\Attributes\WithFortresses;
use Datalogix\GuardianTwoFactor\Actions\EnableTwoFactor;
use Datalogix\GuardianTwoFactor\Actions\PrepareTwoFactorSetup;
use Datalogix\GuardianTwoFactor\Enums\TwoFactorMethod;
use Datalogix\GuardianTwoFactor\Framework\Livewire\Pages\TwoFactorChallenge;
use Datalogix\GuardianTwoFactor\Tests\TestCase;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Notification;
use Livewire\Features\SupportLockedProperties\CannotUpdateLockedPropertyException;
use Livewire\Livewire;
use PHPUnit\Framework\Attributes\Group;
use PragmaRX\Google2FA\Google2FA;

#[Group('livewire')]
class TwoFactorChallengeComponentTest extends TestCase
{
    protected function fortresses(): array
    {
        return [Fortress::make()->basic()->plugin(TwoFactorPlugin::make())];
    }

    protected function createUserWithPendingChallenge(): array
    {
        $user = $this->createUser(['password' => Hash::make('secret123')]);

        $this->actingAs($user);
        Guardian::markPasswordConfirmed();
        $setup = app(PrepareTwoFactorSetup::class)($user);
        $code = app(Google2FA::class)->getCurrentOtp($setup['secret']);
        app(EnableTwoFactor::class)($user, ['code' => $code]);
        $this->app['auth']->guard()->logout();
        session()->flush();

        app(Login::class)(['login' => $user->email, 'password' => 'secret123']);

        return [$user->fresh(), $setup['secret']];
    }

    public function test_it_redirects_to_login_without_a_pending_challenge(): void
    {
        Livewire::test(TwoFactorChallenge::class);

        $this->assertFalse(Guardian::isAuthenticated());
    }

    public function test_it_renders_with_a_pending_challenge(): void
    {
        $this->createUserWithPendingChallenge();

        Livewire::test(TwoFactorChallenge::class)->assertOk();
    }

    public function test_submit_authenticates_with_a_valid_code(): void
    {
        [$user, $secret] = $this->createUserWithPendingChallenge();

        $code = $this->nextOtp($secret);

        Livewire::test(TwoFactorChallenge::class)
            ->set('code', $code)
            ->call('submit');

        $this->assertTrue(Guardian::isAuthenticated());
        $this->assertTrue(Guardian::user()->is($user));
    }

    public function test_submit_fails_with_an_invalid_code(): void
    {
        $this->createUserWithPendingChallenge();

        Livewire::test(TwoFactorChallenge::class)
            ->set('code', '000000')
            ->call('submit')
            ->assertHasErrors('code');

        $this->assertFalse(Guardian::isAuthenticated());
    }

    public function test_a_recovery_code_typed_in_its_own_field_signs_in(): void
    {
        $user = $this->createUser(['password' => Hash::make('secret123')]);
        $this->actingAs($user);
        Guardian::markPasswordConfirmed();
        $setup = app(PrepareTwoFactorSetup::class)($user);
        $recoveryCodes = app(EnableTwoFactor::class)($user, ['code' => app(Google2FA::class)->getCurrentOtp($setup['secret'])]);
        $this->app['auth']->guard()->logout();
        session()->flush();
        app(Login::class)(['login' => $user->email, 'password' => 'secret123']);

        Livewire::test(TwoFactorChallenge::class)
            ->set('recovery_code', $recoveryCodes[0])
            ->call('submit');

        $this->assertTrue(Guardian::user()?->is($user));
    }

    public function test_a_wrong_recovery_code_is_told_under_its_field(): void
    {
        $this->createUserWithPendingChallenge();

        Livewire::test(TwoFactorChallenge::class)
            ->set('recovery_code', 'not-a-recovery-code')
            ->call('submit')
            ->assertHasErrors('recovery_code')
            ->assertSet('recovery_code', '');
    }

    public function test_resend_does_not_throw_for_totp(): void
    {
        $this->createUserWithPendingChallenge();
        Notification::fake();

        Livewire::test(TwoFactorChallenge::class)->call('resend')->assertNoRedirect();

        Notification::assertNothingSent();

    }

    protected function deliveringByEmail(): array
    {
        return [Fortress::make()->basic()->plugin(TwoFactorPlugin::make(method: TwoFactorMethod::Email, challengeResendMaxAttempts: 2))];
    }

    #[WithFortresses('deliveringByEmail')]
    public function test_a_refused_resend_is_told_where_it_shows_whichever_field_is_on_screen(): void
    {
        Notification::fake();
        $user = $this->createUser(['password' => Hash::make('secret123')]);
        $this->actingAs($user);
        Guardian::markPasswordConfirmed();
        app(PrepareTwoFactorSetup::class)($user, TwoFactorMethod::Email);
        app(EnableTwoFactor::class)($user, ['code' => $this->lastDeliveredCode()]);
        $this->app['auth']->guard()->logout();
        session()->flush();
        app(Login::class)(['login' => $user->email, 'password' => 'secret123']);

        $alerts = [];
        $this->app->instance('tallkit', new class($alerts)
        {
            public function __construct(public array &$alerts) {}

            public function alert($message, $type = null): void
            {
                $this->alerts[] = [$message, $type];
            }
        });

        Livewire::test(TwoFactorChallenge::class)
            ->call('resend')
            ->call('resend')
            ->assertHasNoErrors();

        $this->assertCount(1, $alerts);
        $this->assertSame('danger', $alerts[0][1]);
    }

    public function test_the_method_the_page_shows_is_read_only_for_the_browser(): void
    {
        $this->createUserWithPendingChallenge();

        $this->expectException(CannotUpdateLockedPropertyException::class);
        $this->expectExceptionMessage('[method]');

        Livewire::test(TwoFactorChallenge::class)->set('method', 'sms');
    }
}

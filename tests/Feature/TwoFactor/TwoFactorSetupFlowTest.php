<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\TwoFactor;

use Datalogix\Guardian\Events\AccountEventRecorded;
use Datalogix\Guardian\Exceptions\PasswordConfirmationException;
use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\GuardianTwoFactor\Actions\DisableTwoFactor;
use Datalogix\GuardianTwoFactor\Actions\EnableTwoFactor;
use Datalogix\GuardianTwoFactor\Actions\PrepareTwoFactorSetup;
use Datalogix\GuardianTwoFactor\Actions\RegenerateTwoFactorRecoveryCodes;
use Datalogix\GuardianTwoFactor\Enums\TwoFactorMethod;
use Datalogix\GuardianTwoFactor\Events\TwoFactorDisabled;
use Datalogix\GuardianTwoFactor\Events\TwoFactorEnabled;
use Datalogix\GuardianTwoFactor\Events\TwoFactorRecoveryCodesRegenerated;
use Datalogix\GuardianTwoFactor\Exceptions\TwoFactorConfigurationException;
use Datalogix\GuardianTwoFactor\Exceptions\TwoFactorPasswordConfirmationException;
use Datalogix\GuardianTwoFactor\Exceptions\TwoFactorSetupException;
use Datalogix\GuardianTwoFactor\Framework\Livewire\Pages\TwoFactorSetup;
use Datalogix\GuardianTwoFactor\Notifications\TwoFactorCodeNotification;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\Totp;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TwoFactorChallengeVerifier;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TwoFactorSetupContext;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TwoFactorUser;
use Datalogix\GuardianTwoFactor\Tests\TestCase;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Notification;
use Livewire\Livewire;
use Mockery;
use PHPUnit\Framework\Attributes\Group;
use PragmaRX\Google2FA\Google2FA;

class TwoFactorSetupFlowTest extends TestCase
{
    protected function fortresses(): array
    {
        return [Fortress::make()->basic()->plugin(TwoFactorPlugin::make())];
    }

    protected function confirmPassword(): void
    {
        Guardian::markPasswordConfirmed();
    }

    public function test_enabling_two_factor_requires_a_recently_confirmed_password(): void
    {
        $user = $this->createUser();
        $this->actingAs($user);

        $this->expectException(PasswordConfirmationException::class);
        $this->expectExceptionMessage(TwoFactorPasswordConfirmationException::requiredForEnablingTwoFactor()->getMessage());

        app(PrepareTwoFactorSetup::class)($user);
    }

    public function test_prepare_returns_a_secret_uri_and_qr_code(): void
    {
        $user = $this->createUser();
        $this->actingAs($user);
        $this->confirmPassword();

        $setup = app(PrepareTwoFactorSetup::class)($user);

        $this->assertArrayHasKey('secret', $setup);
        $this->assertArrayHasKey('uri', $setup);
        $this->assertArrayHasKey('qr_svg', $setup);
        $this->assertSame('totp', $setup['method']);
        $this->assertStringContainsString('<svg', $setup['qr_svg']);
    }

    public function test_enable_activates_two_factor_with_a_valid_code(): void
    {
        Event::fake([TwoFactorEnabled::class]);

        $user = $this->createUser();
        $this->actingAs($user);
        $this->confirmPassword();

        $setup = app(PrepareTwoFactorSetup::class)($user);
        $code = app(Google2FA::class)->getCurrentOtp($setup['secret']);

        $recoveryCodes = app(EnableTwoFactor::class)($user, ['code' => $code]);

        $this->assertCount(8, $recoveryCodes);

        $fortress = Guardian::getCurrentOrDefaultFortress();
        $this->assertTrue(app(TwoFactorUser::class)->hasTwoFactorEnabled($user->fresh(), $fortress));

        Event::assertDispatched(TwoFactorEnabled::class);
    }

    public function test_enable_rejects_an_invalid_code(): void
    {
        $user = $this->createUser();
        $this->actingAs($user);
        $this->confirmPassword();

        app(PrepareTwoFactorSetup::class)($user);

        $this->expectException(TwoFactorSetupException::class);
        $this->expectExceptionMessage(TwoFactorSetupException::invalidCode()->getMessage());

        app(EnableTwoFactor::class)($user, ['code' => '000000']);
    }

    public function test_enable_fails_without_a_prior_prepare_call(): void
    {
        $user = $this->createUser();
        $this->actingAs($user);
        $this->confirmPassword();

        $this->expectException(TwoFactorSetupException::class);
        $this->expectExceptionMessage(TwoFactorSetupException::missingPendingSecret()->getMessage());

        app(EnableTwoFactor::class)($user, ['code' => '123456']);
    }

    public function test_disable_requires_a_recently_confirmed_password(): void
    {
        $user = $this->enableTwoFactorFor($this->createUser());
        $this->actingAs($user);

        $this->expectException(PasswordConfirmationException::class);
        $this->expectExceptionMessage(TwoFactorPasswordConfirmationException::requiredForDisablingTwoFactor()->getMessage());

        app(DisableTwoFactor::class)($user);
    }

    public function test_disable_clears_the_secret_and_recovery_codes(): void
    {
        Event::fake([TwoFactorDisabled::class]);

        $user = $this->enableTwoFactorFor($this->createUser());
        $this->actingAs($user);
        $this->confirmPassword();

        app(DisableTwoFactor::class)($user);

        $fortress = Guardian::getCurrentOrDefaultFortress();
        $this->assertFalse(app(TwoFactorUser::class)->hasTwoFactorEnabled($user->fresh(), $fortress));

        Event::assertDispatched(TwoFactorDisabled::class);
    }

    public function test_the_method_can_be_given_by_its_name(): void
    {
        $this->assertSame(TwoFactorMethod::Email, TwoFactorPlugin::for(Fortress::make()->basic()->plugin(TwoFactorPlugin::make(method: 'email')))->getTwoFactorMethod());
    }

    public function test_a_method_that_does_not_exist_is_told_on_configuring(): void
    {
        $this->expectException(TwoFactorConfigurationException::class);
        $this->expectExceptionMessage('[whatsapp]');

        Fortress::make()->basic()->plugin(TwoFactorPlugin::make(method: 'whatsapp'));
    }

    public function test_enabling_keeps_this_browser_remembered(): void
    {
        $user = $this->createUser();
        $this->actingAs($user);
        $this->confirmPassword();
        $recaller = Guardian::auth()->getRecallerName();
        $this->app['request']->cookies->set($recaller, $user->getKey().'|old|hash');

        $setup = app(PrepareTwoFactorSetup::class)($user);
        app(EnableTwoFactor::class)($user, ['code' => app(Google2FA::class)->getCurrentOtp($setup['secret'])]);

        $this->assertStringContainsString('|'.$user->fresh()->remember_token.'|', app('cookie')->queued($recaller)?->getValue() ?? '');
    }

    public function test_a_setup_left_by_another_user_is_not_offered(): void
    {
        $left = $this->createUser();
        TwoFactorPlugin::get()->startTwoFactorSetup(app(Totp::class)->generateSecret(), TwoFactorMethod::Totp, $left);

        $this->assertNull(app(TwoFactorSetupContext::class)->pendingSetup($this->createUser()));
        $this->assertNotNull(app(TwoFactorSetupContext::class)->pendingSetup($left));
    }

    public function test_signing_in_to_set_up_two_factor_drops_a_setup_left_in_the_browser(): void
    {
        TwoFactorPlugin::get()->startTwoFactorSetup(app(Totp::class)->generateSecret(), TwoFactorMethod::Totp, $this->createUser());

        TwoFactorPlugin::get()->startPendingTwoFactorSetup($this->createUser());

        $this->assertNull(TwoFactorPlugin::get()->getTwoFactorSetupSession());
    }

    public function test_recovery_codes_are_not_made_without_two_factor(): void
    {
        Event::fake([TwoFactorRecoveryCodesRegenerated::class]);
        $user = $this->createUser();
        $this->actingAs($user);
        $this->confirmPassword();

        $this->assertSame([], app(RegenerateTwoFactorRecoveryCodes::class)($user));
        Event::assertNotDispatched(TwoFactorRecoveryCodesRegenerated::class);
    }

    #[Group('livewire')]
    public function test_the_livewire_page_tells_why_two_factor_cannot_be_disabled(): void
    {
        $alerts = new class
        {
            public array $sent = [];

            public function alert(string $message, ?string $type = null): void
            {
                $this->sent[] = [$message, $type];
            }
        };
        $this->app->instance('tallkit', $alerts);
        TwoFactorPlugin::get()->configure(requireSetupOnLogin: true);
        $user = $this->enableTwoFactorFor($this->createUser());
        $this->actingAs($user);
        $this->confirmPassword();

        Livewire::test(TwoFactorSetup::class)->call('disable');

        $this->assertSame([TwoFactorSetupException::requiredByFortress()->getMessage(), 'danger'], $alerts->sent[0]);
    }

    #[Group('livewire')]
    public function test_the_livewire_page_shows_the_recovery_codes_once(): void
    {
        $user = $this->enableTwoFactorFor($this->createUser());
        $this->actingAs($user);
        $this->confirmPassword();

        $page = Livewire::test(TwoFactorSetup::class)->call('regenerateRecoveryCodes');
        $this->assertCount(8, $page->get('recoveryCodes'));

        $page->call('revokeAllTrustedDevices');
        $this->assertSame([], $page->get('recoveryCodes'));
    }

    public function test_disabling_without_two_factor_tells_nobody(): void
    {
        Event::fake([TwoFactorDisabled::class, AccountEventRecorded::class]);
        $user = $this->createUser();
        $this->actingAs($user);
        $this->confirmPassword();

        app(DisableTwoFactor::class)($user);

        Event::assertNotDispatched(TwoFactorDisabled::class);
        Event::assertNotDispatched(AccountEventRecorded::class);
    }

    public function test_regenerate_recovery_codes_returns_a_fresh_set(): void
    {
        Event::fake([TwoFactorRecoveryCodesRegenerated::class]);

        $user = $this->enableTwoFactorFor($this->createUser());
        $this->actingAs($user);
        $this->confirmPassword();

        $codes = app(RegenerateTwoFactorRecoveryCodes::class)($user);

        $this->assertCount(8, $codes);

        Event::assertDispatched(TwoFactorRecoveryCodesRegenerated::class);
    }

    public function test_regenerate_recovery_codes_requires_a_recently_confirmed_password(): void
    {
        $user = $this->enableTwoFactorFor($this->createUser());
        $this->actingAs($user);

        $this->expectException(PasswordConfirmationException::class);
        $this->expectExceptionMessage(TwoFactorPasswordConfirmationException::requiredForRegeneratingRecoveryCodes()->getMessage());

        app(RegenerateTwoFactorRecoveryCodes::class)($user);
    }

    public function test_the_code_that_enabled_two_factor_cannot_answer_the_challenge(): void
    {
        $user = $this->createUser();
        $this->actingAs($user);
        $this->confirmPassword();

        $setup = app(PrepareTwoFactorSetup::class)($user);
        $code = app(Google2FA::class)->getCurrentOtp($setup['secret']);
        app(EnableTwoFactor::class)($user, ['code' => $code]);

        $result = app(TwoFactorChallengeVerifier::class)->verify($user->fresh(), Guardian::getCurrentOrDefaultFortress(), $code);

        $this->assertFalse($result->isValid());
    }

    public function test_a_pending_sign_in_cannot_prepare_setup_once_two_factor_is_enabled(): void
    {
        $user = $this->enableTwoFactorFor($this->createUser());

        $this->expectException(TwoFactorSetupException::class);
        $this->expectExceptionMessage(TwoFactorSetupException::alreadyEnabled()->getMessage());

        app(PrepareTwoFactorSetup::class)($user);
    }

    public function test_a_pending_sign_in_cannot_replace_a_secret_enabled_meanwhile(): void
    {
        $user = $this->enableTwoFactorFor($this->createUser());
        $secret = app(TwoFactorUser::class)->getTwoFactorSecret($user, Guardian::getCurrentOrDefaultFortress());
        TwoFactorPlugin::get()->startTwoFactorSetup($pendingSecret = app(Totp::class)->generateSecret(), TwoFactorMethod::Totp);

        try {
            app(EnableTwoFactor::class)($user, ['code' => $this->nextOtp($pendingSecret)]);
            $this->fail('The pending setup replaced the enabled secret.');
        } catch (TwoFactorSetupException) {
            // expected
        }

        $this->assertSame($secret, app(TwoFactorUser::class)->getTwoFactorSecret($user->fresh(), Guardian::getCurrentOrDefaultFortress()));
        $this->assertFalse(Guardian::isAuthenticated());
    }

    protected function enableTwoFactorFor($user)
    {
        $this->actingAs($user);
        $this->confirmPassword();

        $setup = app(PrepareTwoFactorSetup::class)($user);
        $code = app(Google2FA::class)->getCurrentOtp($setup['secret']);

        app(EnableTwoFactor::class)($user, ['code' => $code]);

        $this->app['auth']->guard()->logout();
        session()->flush();

        return $user->fresh();
    }

    #[Group('livewire')]
    public function test_users_who_cannot_access_the_fortress_are_forbidden_from_mounting_setup(): void
    {
        $user = $this->createUser(['can_access' => false]);
        $this->actingAs($user);
        Guardian::markPasswordConfirmed();

        Livewire::test(TwoFactorSetup::class)->assertForbidden();
    }

    public function test_enable_itself_requires_a_recently_confirmed_password(): void
    {
        // EnableTwoFactor's own guard, without PrepareTwoFactorSetup throwing first.
        $user = $this->createUser();
        $this->actingAs($user);

        $this->expectException(PasswordConfirmationException::class);
        $this->expectExceptionMessage(TwoFactorPasswordConfirmationException::requiredForEnablingTwoFactor()->getMessage());

        app(EnableTwoFactor::class)($user, ['code' => '123456']);
    }

    public function test_it_throws_when_the_totp_account_label_cannot_be_resolved(): void
    {
        // Only a custom Totp binding can return a blank label: simulated with a partial mock.
        $totp = Mockery::mock(Totp::class)->makePartial();
        $totp->shouldReceive('resolveAccountLabel')->andReturn('');
        $this->app->instance(Totp::class, $totp);

        $user = $this->createUser();
        $this->actingAs($user);
        Guardian::markPasswordConfirmed();
        TwoFactorPlugin::get()->startTwoFactorSetup('JBSWY3DPEHPK3PXP', user: $user);

        try {
            app(PrepareTwoFactorSetup::class)($user);
            $this->fail('The setup was prepared.');
        } catch (TwoFactorSetupException $exception) {
            $this->assertSame(TwoFactorSetupException::invalidAccountLabel()->getMessage(), $exception->getMessage());
        }

        // Refused before anything changed: the setup in progress is kept.
        $this->assertSame('JBSWY3DPEHPK3PXP', TwoFactorPlugin::get()->getTwoFactorSetupSession($user)['secret']);
    }

    public function test_preparing_setup_for_a_delivery_based_method_sends_a_code(): void
    {
        Notification::fake();

        $user = $this->createUser();
        $this->actingAs($user);
        Guardian::markPasswordConfirmed();

        app(PrepareTwoFactorSetup::class)($user, TwoFactorMethod::Email);

        Notification::assertSentOnDemand(TwoFactorCodeNotification::class);
    }
}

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
use Datalogix\GuardianTwoFactor\Tests\Fixtures\NonModelTwoFactorUser;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Notification;
use Livewire\Livewire;
use Mockery;
use PragmaRX\Google2FA\Google2FA;

use function Orchestra\Testbench\Pest\defineEnvironment;

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [Fortress::make()->basic()->plugin(TwoFactorPlugin::make())]);
});

function confirmPassword(): void
{
    Guardian::markPasswordConfirmed();
}

function enableTwoFactorFor($user)
{
    test()->actingAs($user);
    confirmPassword();

    $setup = app(PrepareTwoFactorSetup::class)($user);
    $code = app(Google2FA::class)->getCurrentOtp($setup['secret']);

    app(EnableTwoFactor::class)($user, ['code' => $code]);

    app('auth')->guard()->logout();
    session()->flush();

    return $user->fresh();
}

test('enabling two-factor requires a recently confirmed password', function () {
    $user = $this->createUser();
    $this->actingAs($user);

    $this->expectException(PasswordConfirmationException::class);
    $this->expectExceptionMessage(TwoFactorPasswordConfirmationException::requiredForEnablingTwoFactor()->getMessage());

    app(PrepareTwoFactorSetup::class)($user);
});

test('prepare returns a secret URI and QR code', function () {
    $user = $this->createUser();
    $this->actingAs($user);
    confirmPassword();

    $setup = app(PrepareTwoFactorSetup::class)($user);

    expect($setup)->toHaveKey('secret');
    expect($setup)->toHaveKey('uri');
    expect($setup)->toHaveKey('qr_svg');
    expect($setup['method'])->toBe('totp');
    expect($setup['qr_svg'])->toContain('<svg');
});

test('enable activates two-factor with a valid code', function () {
    Event::fake([TwoFactorEnabled::class]);

    $user = $this->createUser();
    $this->actingAs($user);
    confirmPassword();

    $setup = app(PrepareTwoFactorSetup::class)($user);
    $code = app(Google2FA::class)->getCurrentOtp($setup['secret']);

    $recoveryCodes = app(EnableTwoFactor::class)($user, ['code' => $code]);

    expect($recoveryCodes)->toHaveCount(8);

    $fortress = Guardian::getCurrentOrDefaultFortress();
    expect(app(TwoFactorUser::class)->hasTwoFactorEnabled($user->fresh(), $fortress))->toBeTrue();

    Event::assertDispatched(TwoFactorEnabled::class);
});

test('enable rejects an invalid code', function () {
    $user = $this->createUser();
    $this->actingAs($user);
    confirmPassword();

    app(PrepareTwoFactorSetup::class)($user);

    $this->expectException(TwoFactorSetupException::class);
    $this->expectExceptionMessage(TwoFactorSetupException::invalidCode()->getMessage());

    app(EnableTwoFactor::class)($user, ['code' => '000000']);
});

test('enable fails without a prior prepare call', function () {
    $user = $this->createUser();
    $this->actingAs($user);
    confirmPassword();

    $this->expectException(TwoFactorSetupException::class);
    $this->expectExceptionMessage(TwoFactorSetupException::missingPendingSecret()->getMessage());

    app(EnableTwoFactor::class)($user, ['code' => '123456']);
});

test('disable requires a recently confirmed password', function () {
    $user = enableTwoFactorFor($this->createUser());
    $this->actingAs($user);

    $this->expectException(PasswordConfirmationException::class);
    $this->expectExceptionMessage(TwoFactorPasswordConfirmationException::requiredForDisablingTwoFactor()->getMessage());

    app(DisableTwoFactor::class)($user);
});

test('disable clears the secret and recovery codes', function () {
    Event::fake([TwoFactorDisabled::class]);

    $user = enableTwoFactorFor($this->createUser());
    $this->actingAs($user);
    confirmPassword();

    app(DisableTwoFactor::class)($user);

    $fortress = Guardian::getCurrentOrDefaultFortress();
    expect(app(TwoFactorUser::class)->hasTwoFactorEnabled($user->fresh(), $fortress))->toBeFalse();

    Event::assertDispatched(TwoFactorDisabled::class);
});

test('the method can be given by its name', function () {
    expect(TwoFactorPlugin::for(Fortress::make()->basic()->plugin(TwoFactorPlugin::make(method: 'email')))->getTwoFactorMethod())->toBe(TwoFactorMethod::Email);
});

test('a method that does not exist is told on configuring', function () {
    $this->expectException(TwoFactorConfigurationException::class);
    $this->expectExceptionMessage('[whatsapp]');

    Fortress::make()->basic()->plugin(TwoFactorPlugin::make(method: 'whatsapp'));
});

test('enabling keeps this browser remembered', function () {
    $user = $this->createUser();
    $this->actingAs($user);
    confirmPassword();
    $recaller = Guardian::auth()->getRecallerName();
    $this->app['request']->cookies->set($recaller, $user->getKey().'|old|hash');

    $setup = app(PrepareTwoFactorSetup::class)($user);
    app(EnableTwoFactor::class)($user, ['code' => app(Google2FA::class)->getCurrentOtp($setup['secret'])]);

    expect(app('cookie')->queued($recaller)?->getValue() ?? '')->toContain('|'.$user->fresh()->remember_token.'|');
});

test('a setup left by another user is not offered', function () {
    $left = $this->createUser();
    TwoFactorPlugin::get()->startTwoFactorSetup(app(Totp::class)->generateSecret(), TwoFactorMethod::Totp, $left);

    expect(app(TwoFactorSetupContext::class)->pendingSetup($this->createUser()))->toBeNull();
    expect(app(TwoFactorSetupContext::class)->pendingSetup($left))->not->toBeNull();
});

test('logging in to set up two-factor drops a setup left in the browser', function () {
    TwoFactorPlugin::get()->startTwoFactorSetup(app(Totp::class)->generateSecret(), TwoFactorMethod::Totp, $this->createUser());

    TwoFactorPlugin::get()->startPendingTwoFactorSetup($this->createUser());

    expect(TwoFactorPlugin::get()->getTwoFactorSetupSession())->toBeNull();
});

test('recovery codes are not made without two-factor', function () {
    Event::fake([TwoFactorRecoveryCodesRegenerated::class]);
    $user = $this->createUser();
    $this->actingAs($user);
    confirmPassword();

    expect(app(RegenerateTwoFactorRecoveryCodes::class)($user))->toBe([]);
    Event::assertNotDispatched(TwoFactorRecoveryCodesRegenerated::class);
});

test('the Livewire page tells why two-factor cannot be disabled', function () {
    TwoFactorPlugin::get()->configure(requireSetupOnLogin: true);
    $user = enableTwoFactorFor($this->createUser());
    $this->actingAs($user);
    confirmPassword();

    Livewire::test(TwoFactorSetup::class)->call('disable');

    expect([session('status'), session('status_type')])->toBe([TwoFactorSetupException::requiredByFortress()->getMessage(), 'danger']);
})->group('livewire');

test('the Livewire page shows the recovery codes once', function () {
    $user = enableTwoFactorFor($this->createUser());
    $this->actingAs($user);
    confirmPassword();

    $page = Livewire::test(TwoFactorSetup::class)->call('regenerateRecoveryCodes');
    expect($page->get('recoveryCodes'))->toHaveCount(8);

    $page->call('revokeAllTrustedDevices');
    expect($page->get('recoveryCodes'))->toBe([]);
})->group('livewire');

test('disabling without two-factor tells nobody', function () {
    Event::fake([TwoFactorDisabled::class, AccountEventRecorded::class]);
    $user = $this->createUser();
    $this->actingAs($user);
    confirmPassword();

    app(DisableTwoFactor::class)($user);

    Event::assertNotDispatched(TwoFactorDisabled::class);
    Event::assertNotDispatched(AccountEventRecorded::class);
});

test('regenerate recovery codes returns a fresh set', function () {
    Event::fake([TwoFactorRecoveryCodesRegenerated::class]);

    $user = enableTwoFactorFor($this->createUser());
    $this->actingAs($user);
    confirmPassword();

    $codes = app(RegenerateTwoFactorRecoveryCodes::class)($user);

    expect($codes)->toHaveCount(8);

    Event::assertDispatched(TwoFactorRecoveryCodesRegenerated::class);
});

test('regenerate recovery codes requires a recently confirmed password', function () {
    $user = enableTwoFactorFor($this->createUser());
    $this->actingAs($user);

    $this->expectException(PasswordConfirmationException::class);
    $this->expectExceptionMessage(TwoFactorPasswordConfirmationException::requiredForRegeneratingRecoveryCodes()->getMessage());

    app(RegenerateTwoFactorRecoveryCodes::class)($user);
});

test('the code that enabled two-factor cannot answer the challenge', function () {
    $user = $this->createUser();
    $this->actingAs($user);
    confirmPassword();

    $setup = app(PrepareTwoFactorSetup::class)($user);
    $code = app(Google2FA::class)->getCurrentOtp($setup['secret']);
    app(EnableTwoFactor::class)($user, ['code' => $code]);

    $result = app(TwoFactorChallengeVerifier::class)->verify($user->fresh(), Guardian::getCurrentOrDefaultFortress(), $code);

    expect($result->isValid())->toBeFalse();
});

test('a pending login cannot prepare setup once two-factor is enabled', function () {
    $user = enableTwoFactorFor($this->createUser());

    $this->expectException(TwoFactorSetupException::class);
    $this->expectExceptionMessage(TwoFactorSetupException::alreadyEnabled()->getMessage());

    app(PrepareTwoFactorSetup::class)($user);
});

test('a pending login cannot replace a secret enabled meanwhile', function () {
    $user = enableTwoFactorFor($this->createUser());
    $secret = app(TwoFactorUser::class)->getTwoFactorSecret($user, Guardian::getCurrentOrDefaultFortress());
    TwoFactorPlugin::get()->startTwoFactorSetup($pendingSecret = app(Totp::class)->generateSecret(), TwoFactorMethod::Totp);

    try {
        app(EnableTwoFactor::class)($user, ['code' => $this->nextOtp($pendingSecret)]);
        $this->fail('The pending setup replaced the enabled secret.');
    } catch (TwoFactorSetupException) {
        // expected
    }

    expect(app(TwoFactorUser::class)->getTwoFactorSecret($user->fresh(), Guardian::getCurrentOrDefaultFortress()))->toBe($secret);
    expect(Guardian::isAuthenticated())->toBeFalse();
});

test('users who cannot access the fortress are forbidden from mounting setup', function () {
    $user = $this->createUser(['can_access' => false]);
    $this->actingAs($user);
    Guardian::markPasswordConfirmed();

    Livewire::test(TwoFactorSetup::class)->assertForbidden();
})->group('livewire');

test('enable itself requires a recently confirmed password', function () {
    // EnableTwoFactor's own guard, without PrepareTwoFactorSetup throwing first.
    $user = $this->createUser();
    $this->actingAs($user);

    $this->expectException(PasswordConfirmationException::class);
    $this->expectExceptionMessage(TwoFactorPasswordConfirmationException::requiredForEnablingTwoFactor()->getMessage());

    app(EnableTwoFactor::class)($user, ['code' => '123456']);
});

it('throws when the TOTP account label cannot be resolved', function () {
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
        expect($exception->getMessage())->toBe(TwoFactorSetupException::invalidAccountLabel()->getMessage());
    }

    // Refused before anything changed: the setup in progress is kept.
    expect(TwoFactorPlugin::get()->getTwoFactorSetupSession($user)['secret'])->toBe('JBSWY3DPEHPK3PXP');
});

test('preparing setup for a delivery based method sends a code', function () {
    Notification::fake();

    $user = $this->createUser();
    $this->actingAs($user);
    Guardian::markPasswordConfirmed();

    app(PrepareTwoFactorSetup::class)($user, TwoFactorMethod::Email);

    Notification::assertSentOnDemand(TwoFactorCodeNotification::class);
});

test('a user that is not an eloquent model cannot set it up', function () {
    $this->expectException(TwoFactorSetupException::class);
    $this->expectExceptionMessage(TwoFactorSetupException::unsupportedUser()->getMessage());

    app(PrepareTwoFactorSetup::class)(new NonModelTwoFactorUser);
});

test('the window of the codes sent is at least a second', function () {
    $this->expectException(TwoFactorConfigurationException::class);
    $this->expectExceptionMessage('counts the two-factor codes sent over [0] seconds');

    TwoFactorPlugin::get()->configure(twoFactorSetupResendDecaySeconds: 0);
});

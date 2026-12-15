<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\Framework\Livewire\Pages;

use Datalogix\Guardian\Actions\Login;
use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\GuardianTwoFactor\Actions\EnableTwoFactor;
use Datalogix\GuardianTwoFactor\Actions\PrepareTwoFactorSetup;
use Datalogix\GuardianTwoFactor\Framework\Livewire\Pages\TwoFactorChallenge;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Notification;
use Livewire\Features\SupportLockedProperties\CannotUpdateLockedPropertyException;
use Livewire\Livewire;
use PragmaRX\Google2FA\Google2FA;

use function Orchestra\Testbench\Pest\defineEnvironment;

pest()->group('livewire');

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [Fortress::make()->basic()->plugin(TwoFactorPlugin::make())]);
});

function createUserWithPendingChallenge(): array
{
    $user = test()->createUser(['password' => Hash::make('secret123')]);

    test()->actingAs($user);
    Guardian::markPasswordConfirmed();
    $setup = app(PrepareTwoFactorSetup::class)($user);
    $code = app(Google2FA::class)->getCurrentOtp($setup['secret']);
    app(EnableTwoFactor::class)($user, ['code' => $code]);
    app('auth')->guard()->logout();
    session()->flush();

    app(Login::class)(['identifier' => $user->email, 'password' => 'secret123']);

    return [$user->fresh(), $setup['secret']];
}

it('redirects to login without a pending challenge', function () {
    Livewire::test(TwoFactorChallenge::class);

    expect(Guardian::isAuthenticated())->toBeFalse();
});

it('renders with a pending challenge', function () {
    createUserWithPendingChallenge();

    Livewire::test(TwoFactorChallenge::class)->assertOk();
});

test('submit authenticates with a valid code', function () {
    [$user, $secret] = createUserWithPendingChallenge();

    $code = $this->nextOtp($secret);

    Livewire::test(TwoFactorChallenge::class)
        ->set('code', $code)
        ->call('submit');

    expect(Guardian::isAuthenticated())->toBeTrue();
    expect(Guardian::user()->is($user))->toBeTrue();
});

test('submit fails with an invalid code', function () {
    createUserWithPendingChallenge();

    Livewire::test(TwoFactorChallenge::class)
        ->set('code', '000000')
        ->call('submit')
        ->assertHasErrors('code');

    expect(Guardian::isAuthenticated())->toBeFalse();
});

test('a recovery code typed in its own field logs in', function () {
    $user = $this->createUser(['password' => Hash::make('secret123')]);
    $this->actingAs($user);
    Guardian::markPasswordConfirmed();
    $setup = app(PrepareTwoFactorSetup::class)($user);
    $recoveryCodes = app(EnableTwoFactor::class)($user, ['code' => app(Google2FA::class)->getCurrentOtp($setup['secret'])]);
    $this->app['auth']->guard()->logout();
    session()->flush();
    app(Login::class)(['identifier' => $user->email, 'password' => 'secret123']);

    Livewire::test(TwoFactorChallenge::class)
        ->set('recovery_code', $recoveryCodes[0])
        ->call('submit');

    expect(Guardian::user()?->is($user))->toBeTrue();
});

test('a wrong recovery code is told under its field', function () {
    createUserWithPendingChallenge();

    Livewire::test(TwoFactorChallenge::class)
        ->set('recovery_code', 'not-a-recovery-code')
        ->call('submit')
        ->assertHasErrors('recovery_code')
        ->assertSet('recovery_code', '');
});

test('resend does not throw for TOTP', function () {
    createUserWithPendingChallenge();
    Notification::fake();

    Livewire::test(TwoFactorChallenge::class)->call('resend')->assertNoRedirect();

    Notification::assertNothingSent();
});

test('the method the page shows is read only for the browser', function () {
    createUserWithPendingChallenge();

    $this->expectException(CannotUpdateLockedPropertyException::class);
    $this->expectExceptionMessage('[method]');

    Livewire::test(TwoFactorChallenge::class)->set('method', 'sms');
});

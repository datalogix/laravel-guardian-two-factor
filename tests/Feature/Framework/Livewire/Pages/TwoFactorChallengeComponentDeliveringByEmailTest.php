<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\Framework\Livewire\Pages;

use Datalogix\Guardian\Actions\Login;
use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\GuardianTwoFactor\Actions\EnableTwoFactor;
use Datalogix\GuardianTwoFactor\Actions\PrepareTwoFactorSetup;
use Datalogix\GuardianTwoFactor\Enums\TwoFactorMethod;
use Datalogix\GuardianTwoFactor\Exceptions\TwoFactorChallengeException;
use Datalogix\GuardianTwoFactor\Framework\Livewire\Pages\TwoFactorChallenge;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Notification;
use Livewire\Livewire;

use function Orchestra\Testbench\Pest\defineEnvironment;

pest()->group('livewire');

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [Fortress::make()->basic()->plugin(TwoFactorPlugin::make(method: TwoFactorMethod::Email, twoFactorChallengeResendMaxAttempts: 2))]);
});

test('a refused resend is told where it shows whichever field is on screen', function () {
    Notification::fake();
    $user = $this->createUser(['password' => Hash::make('secret123')]);
    $this->actingAs($user);
    Guardian::markPasswordConfirmed();
    app(PrepareTwoFactorSetup::class)($user, TwoFactorMethod::Email);
    app(EnableTwoFactor::class)($user, ['code' => $this->lastDeliveredCode()]);
    $this->app['auth']->guard()->logout();
    session()->flush();
    app(Login::class)(['identifier' => $user->email, 'password' => 'secret123']);

    Livewire::test(TwoFactorChallenge::class)
        ->call('resend')
        ->assertHasNoErrors();

    expect(session('status'))->toBeNull();

    Livewire::test(TwoFactorChallenge::class)
        ->call('resend')
        ->assertHasNoErrors();

    expect(session('status'))->toMatch($this->rateLimitedPattern(TwoFactorChallengeException::class));
    expect(session('status_type'))->toBe('danger');
});

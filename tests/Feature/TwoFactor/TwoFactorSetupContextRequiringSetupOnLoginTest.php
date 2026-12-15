<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\TwoFactor;

use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\GuardianTwoFactor\Actions\DisableTwoFactor;
use Datalogix\GuardianTwoFactor\Exceptions\TwoFactorSetupException;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TwoFactorUser;
use Datalogix\GuardianTwoFactor\Tests\Concerns\ReadsTheSetupContext;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Support\Facades\DB;

use function Orchestra\Testbench\Pest\defineEnvironment;

uses(ReadsTheSetupContext::class);

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [Fortress::make()->basic()->plugin(TwoFactorPlugin::make(requireSetupOnLogin: true))]);
});

test('two-factor cannot be disabled when the fortress requires it', function () {
    $user = $this->loginWithConfirmedPassword();
    $this->enableTwoFactor($user);

    expect($this->context()->summary($user->fresh())['canDisable'])->toBeFalse();

    try {
        app(DisableTwoFactor::class)($user->fresh());
        $this->fail('Two-factor authentication was disabled although the fortress requires it.');
    } catch (TwoFactorSetupException $exception) {
        expect($exception->errors())->toBe(TwoFactorSetupException::requiredByFortress()->errors());
    }

    expect(app(TwoFactorUser::class)->hasTwoFactorEnabled($user->fresh(), Guardian::getCurrentOrDefaultFortress()))->toBeTrue();
});

test('a secret that cannot be read can still be disabled to set it up again', function () {
    $user = $this->loginWithConfirmedPassword();
    $this->enableTwoFactor($user);

    DB::table('users')->where('id', $user->id)->update(['two_factor_secret' => 'not-encrypted-data']);
    $this->app->forgetInstance(TwoFactorUser::class);

    expect($this->context()->summary($user->fresh())['canDisable'])->toBeTrue();

    app(DisableTwoFactor::class)($user->fresh());

    expect(DB::table('users')->where('id', $user->id)->value('two_factor_secret'))->toBeNull();
});

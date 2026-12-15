<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\TwoFactor;

use Datalogix\Guardian\Actions\Login;
use Datalogix\Guardian\Fortress;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;
use Illuminate\Validation\ValidationException;

use function Orchestra\Testbench\Pest\defineEnvironment;

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [Fortress::make()->basic()->plugin(TwoFactorPlugin::make(requireSetupOnLogin: true))]);
});

test('login reports a friendly error when the stored secret is unreadable', function () {
    $user = $this->createUser(['password' => Hash::make('secret123')]);
    DB::table('users')->where('id', $user->id)->update(['two_factor_secret' => 'not-encrypted-data']);

    $this->expectException(ValidationException::class);

    try {
        app(Login::class)(['identifier' => $user->email, 'password' => 'secret123']);
    } catch (ValidationException $exception) {
        expect($exception->errors()['identifier'][0])->toContain('could not be verified');

        throw $exception;
    }
});

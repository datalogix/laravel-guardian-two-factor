<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\Auth;

use Datalogix\Guardian\Events\CollectingUserData;
use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TrustedDevices;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;

use function Orchestra\Testbench\Pest\defineEnvironment;

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [Fortress::make()->basic()->plugin(TwoFactorPlugin::make(rememberOnDevice: true))]);
});

test('trusted devices come from every fortress', function () {
    $user = $this->createUser();
    $admin = Fortress::make()->admin();
    app(TrustedDevices::class)->issue($admin, $user);
    app(TrustedDevices::class)->issue(Guardian::getCurrentOrDefaultFortress(), $user);

    event($collecting = new CollectingUserData(Guardian::getCurrentOrDefaultFortress(), $user));
    $data = $collecting->sections()['two-factor'];

    expect(array_column($data['trusted_devices'], 'fortress_id'))->toEqualCanonicalizing(['admin', 'default']);
    expect($data['trusted_devices'][0])->not->toHaveKey('token_hash');
});

test('the two-factor status and the trusted devices share one section', function () {
    $user = $this->createUser();

    event($collecting = new CollectingUserData(Guardian::getCurrentOrDefaultFortress(), $user));

    expect(array_keys($collecting->sections()))->toBe(['two-factor']);
    expect($collecting->sections()['two-factor'])->toBe(['enabled' => false, 'trusted_devices' => []]);
});

test('a fortress without two-factor still exports the trusted devices', function () {
    $user = $this->createUser();
    app(TrustedDevices::class)->issue(Guardian::getCurrentOrDefaultFortress(), $user);

    event($collecting = new CollectingUserData(Fortress::make()->admin(), $user));

    expect(array_keys($collecting->sections()['two-factor']))->toBe(['trusted_devices']);
    expect(array_column($collecting->sections()['two-factor']['trusted_devices'], 'fortress_id'))->toBe(['default']);
});

test('a secret that cannot be read does not stop the export', function () {
    $user = $this->createUser();
    $user->forceFill(['two_factor_secret' => 'not-encrypted-data', 'two_factor_confirmed_at' => now()])->save();

    event($collecting = new CollectingUserData(Guardian::getCurrentOrDefaultFortress(), $user));

    expect($collecting->sections()['two-factor'])->toMatchArray(['enabled' => true, 'method' => null, 'recovery_codes_left' => 0]);
});

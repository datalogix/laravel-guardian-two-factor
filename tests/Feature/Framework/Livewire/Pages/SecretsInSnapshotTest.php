<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\Framework\Livewire\Pages;

use Closure;
use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\GuardianTwoFactor\Actions\EnableTwoFactor;
use Datalogix\GuardianTwoFactor\Actions\PrepareTwoFactorSetup;
use Datalogix\GuardianTwoFactor\Framework\Livewire\Pages\TwoFactorChallenge;
use Datalogix\GuardianTwoFactor\Framework\Livewire\Pages\TwoFactorSetup;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Livewire\Livewire;
use PragmaRX\Google2FA\Google2FA;

use function Orchestra\Testbench\Pest\defineEnvironment;

// Livewire sends public properties back to the browser: a secret must not outlive the action.

const SECRET = 'MySecretPassw0rd!';

const CODE = '987654';

pest()->group('livewire');

defineEnvironment(function () {
    $this->withFortresses(
        // With a field to accept, so a registration without accepting it fails.
        fn (): array => [Fortress::make()->product()->default()->registrationField('terms', ['accepted'])->plugin(TwoFactorPlugin::make())]);
});

function userWithTwoFactor()
{
    $user = test()->createUser();
    test()->actingAs($user);
    Guardian::markPasswordConfirmed();

    $setup = app(PrepareTwoFactorSetup::class)($user);
    app(EnableTwoFactor::class)($user, ['code' => app(Google2FA::class)->getCurrentOtp($setup['secret'])]);

    return $user->fresh();
}

test('a failed attempt does not send the secret back to the browser', function (string $page, Closure $arrange, array $fields, string $action, array $mount = []) {
    $arrange();

    $component = Livewire::test($page, $mount);

    if ($page === TwoFactorSetup::class) {
        // Preparing starts a new setup, which clears the code typed so far.
        $component->call('prepare');
    }

    foreach ($fields as $field => $value) {
        $component->set($field, $value);
    }

    $component->call($action)->assertHasErrors();

    $snapshot = json_encode($component->snapshot);
    expect($snapshot)->not->toContain(SECRET);
    expect($snapshot)->not->toContain(CODE);
})->with([
    'answering the two-factor challenge' => [TwoFactorChallenge::class, function () {
        $user = userWithTwoFactor();
        app('auth')->guard()->logout();
        TwoFactorPlugin::get()->startTwoFactorChallenge($user);
    }, ['code' => CODE], 'submit'],
    'enabling two-factor authentication' => [TwoFactorSetup::class, function () {
        test()->actingAs(test()->createUser());
        Guardian::markPasswordConfirmed();
    }, ['code' => CODE], 'enable'],
]);

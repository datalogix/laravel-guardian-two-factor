<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\Commands;

use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\Guardian\Testing\Fixtures\Prunables\RecordingPrunable;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TrustedDevices;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Support\Facades\DB;

use function Orchestra\Testbench\Pest\defineEnvironment;

defineEnvironment(function () {
    $this->withFortresses(fn (): array => [Fortress::make()->basic()->plugin(TwoFactorPlugin::make(rememberOnDevice: true))->prunable('plans', RecordingPrunable::class)]);
});

afterEach(function () {
    RecordingPrunable::$runs = [];
});

it('prunes every table at once', function () {
    $fortress = Guardian::getCurrentOrDefaultFortress();
    $user = $this->createUser();

    app(TrustedDevices::class)->issue($fortress, $user, 1);
    $this->travel(91)->days();
    app(TrustedDevices::class)->issue($fortress, $user, 30);

    $this->artisan('guardian:prune')
        ->expectsOutput('Pruned 1 trusted device(s) and 3 plan(s).')
        ->assertSuccessful();

    expect(DB::table('guardian_two_factor_trusted_devices')->count())->toBe(1);
    expect(RecordingPrunable::$runs)->toHaveCount(1);
});

test('days that are not a whole number prune nothing', function () {
    $user = $this->createUser();
    app(TrustedDevices::class)->issue(Guardian::getCurrentOrDefaultFortress(), $user, 1);
    $this->travel(91)->days();

    $this->artisan('guardian:prune', ['--days' => ['trusted-devices=ninety']])
        ->expectsOutput('The days of [trusted-devices] must be a whole number, 0 or more.')
        ->assertFailed();

    $this->artisan('guardian:prune', ['--days' => ['trusted-devices=-1']])->assertFailed();
    $this->artisan('guardian:prune', ['--days' => ['trusted-devices=1.5']])->assertFailed();
    $this->artisan('guardian:prune', ['--days' => ['trusted-devices']])->assertFailed();

    expect(DB::table('guardian_two_factor_trusted_devices')->count())->toBe(1);
    expect(RecordingPrunable::$runs)->toBe([]);
});

test('an unknown name prunes nothing', function () {
    $user = $this->createUser();
    app(TrustedDevices::class)->issue(Guardian::getCurrentOrDefaultFortress(), $user, 1);
    $this->travel(100)->days();

    $this->artisan('guardian:prune', ['--days' => ['events=5']])
        ->expectsOutput('There is nothing named [events] to prune: use one of trusted-devices, plans.')
        ->assertFailed();

    expect(DB::table('guardian_two_factor_trusted_devices')->count())->toBe(1);
    expect(RecordingPrunable::$runs)->toBe([]);
});

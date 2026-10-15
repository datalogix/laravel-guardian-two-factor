<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\Commands;

use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\GuardianPluginKit\Testing\Fixtures\Plugins\RecordingPrunable;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TrustedDevices;
use Datalogix\GuardianTwoFactor\Tests\TestCase;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Support\Facades\DB;

class PruneCommandTest extends TestCase
{
    protected function fortresses(): array
    {
        return [Fortress::make()->basic()->plugin(TwoFactorPlugin::make(rememberOnDevice: true))->prunable('plans', RecordingPrunable::class)];
    }

    protected function tearDown(): void
    {
        RecordingPrunable::$runs = [];

        parent::tearDown();
    }

    public function test_it_prunes_every_table_at_once(): void
    {
        $fortress = Guardian::getCurrentOrDefaultFortress();
        $user = $this->createUser();

        app(TrustedDevices::class)->issue($fortress, $user, 1);
        $this->travel(91)->days();
        app(TrustedDevices::class)->issue($fortress, $user, 30);

        $this->artisan('guardian:prune')
            ->expectsOutput('Pruned 1 trusted device(s) and 3 plan(s).')
            ->assertSuccessful();

        $this->assertSame(1, DB::table('two_factor_trusted_devices')->count());
        $this->assertCount(1, RecordingPrunable::$runs);
    }

    public function test_days_that_are_not_a_whole_number_prune_nothing(): void
    {
        $user = $this->createUser();
        app(TrustedDevices::class)->issue(Guardian::getCurrentOrDefaultFortress(), $user, 1);
        $this->travel(91)->days();

        $this->artisan('guardian:prune', ['--days' => ['trusted-devices=ninety']])
            ->expectsOutput('The days of [trusted-devices] must be a whole number, 0 or more.')
            ->assertFailed();

        $this->artisan('guardian:prune', ['--days' => ['trusted-devices=-1']])->assertFailed();
        $this->artisan('guardian:prune', ['--days' => ['trusted-devices=1.5']])->assertFailed();
        $this->artisan('guardian:prune', ['--days' => ['trusted-devices']])->assertFailed();

        $this->assertSame(1, DB::table('two_factor_trusted_devices')->count());
        $this->assertSame([], RecordingPrunable::$runs);
    }

    public function test_an_unknown_name_prunes_nothing(): void
    {
        $user = $this->createUser();
        app(TrustedDevices::class)->issue(Guardian::getCurrentOrDefaultFortress(), $user, 1);
        $this->travel(100)->days();

        $this->artisan('guardian:prune', ['--days' => ['events=5']])
            ->expectsOutput('There is nothing named [events] to prune: use one of trusted-devices, plans.')
            ->assertFailed();

        $this->assertSame(1, DB::table('two_factor_trusted_devices')->count());
        $this->assertSame([], RecordingPrunable::$runs);
    }
}

<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\TwoFactor;

use Datalogix\GuardianTwoFactor\Support\TwoFactor\TwoFactorUser;
use Datalogix\GuardianTwoFactor\Tests\TestCase;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

class TwoFactorUserColumnsTest extends TestCase
{
    public function test_a_column_added_after_the_worker_started_is_found_by_the_next_request(): void
    {
        $user = $this->createUser();
        $hasColumn = fn (TwoFactorUser $twoFactorUser) => (fn () => $this->hasColumn($user, 'added_later'))->call($twoFactorUser);

        $this->assertFalse($hasColumn(new TwoFactorUser));

        Schema::table('users', fn (Blueprint $table) => $table->string('added_later')->nullable());

        $this->assertTrue($hasColumn(new TwoFactorUser));
    }
}

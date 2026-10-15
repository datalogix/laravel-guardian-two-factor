<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\Auth;

use Datalogix\Guardian\Actions\Login;
use Datalogix\Guardian\Events\AccountEventRecorded;
use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\GuardianTwoFactor\Actions\ConfirmTwoFactorChallenge;
use Datalogix\GuardianTwoFactor\Actions\EnableTwoFactor;
use Datalogix\GuardianTwoFactor\Actions\PrepareTwoFactorSetup;
use Datalogix\GuardianTwoFactor\Exceptions\TwoFactorChallengeException;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TrustedDevices;
use Datalogix\GuardianTwoFactor\Tests\TestCase;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Notification;
use PragmaRX\Google2FA\Google2FA;

class AccountEventsTwoFactorTest extends TestCase
{
    /**
     * @var list<AccountEventRecorded>
     */
    protected array $occurred = [];

    protected function fortresses(): array
    {
        return [Fortress::make()->basic()->plugin(TwoFactorPlugin::make(rememberOnDevice: true))];
    }

    protected function setUp(): void
    {
        parent::setUp();

        Notification::fake();
        Event::listen(AccountEventRecorded::class, function (AccountEventRecorded $event) {
            $this->occurred[] = $event;
        });
    }

    protected function types(): array
    {
        return array_map(fn (AccountEventRecorded $event) => $event->event->value, $this->occurred);
    }

    protected function withTwoFactor(): array
    {
        $user = $this->createUser(['password' => Hash::make('secret123')]);
        $this->actingAs($user);
        Guardian::markPasswordConfirmed();

        $setup = app(PrepareTwoFactorSetup::class)($user);
        app(EnableTwoFactor::class)($user, ['code' => app(Google2FA::class)->getCurrentOtp($setup['secret'])]);

        $this->app['auth']->guard()->logout();
        session()->flush();
        $this->occurred = [];

        return [$user->fresh(), $setup['secret']];
    }

    public function test_a_wrong_code_is_recorded_and_the_sign_in_says_its_second_step(): void
    {
        [$user, $secret] = $this->withTwoFactor();
        app(Login::class)(['login' => $user->email, 'password' => 'secret123']);

        try {
            app(ConfirmTwoFactorChallenge::class)(['code' => '000000']);
        } catch (TwoFactorChallengeException) {
        }

        app(ConfirmTwoFactorChallenge::class)(['code' => $this->nextOtp($secret)]);

        $this->assertSame(['two_factor_challenge_failed', 'login_succeeded'], $this->types());
        $this->assertSame(['method' => 'password', 'two_factor' => 'totp'], end($this->occurred)->details);
    }

    public function test_revoking_trusted_devices_is_recorded(): void
    {
        $user = $this->createUser();
        app(TrustedDevices::class)->issue(Guardian::getCurrentOrDefaultFortress(), $user);
        app(TrustedDevices::class)->issue(Guardian::getCurrentOrDefaultFortress(), $user);

        TwoFactorPlugin::get()->revokeAllTrustedTwoFactorDevices($user);

        $this->assertSame(['trusted_devices_revoked'], $this->types());
        $this->assertSame($user->getKey(), $this->occurred[0]->user->getKey());
        $this->assertSame(Guardian::getCurrentOrDefaultFortress(), $this->occurred[0]->fortress);
        $this->assertSame(['count' => 2], $this->occurred[0]->details);
    }
}

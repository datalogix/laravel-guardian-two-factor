<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\Concerns;

use Datalogix\Guardian\Actions\Login;
use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\Guardian\Support\AuthenticationFlowResult;
use Datalogix\GuardianPluginKit\Testing\Attributes\WithFortresses;
use Datalogix\GuardianTwoFactor\Actions\EnableTwoFactor;
use Datalogix\GuardianTwoFactor\Actions\PrepareTwoFactorSetup;
use Datalogix\GuardianTwoFactor\Enums\TwoFactorMethod;
use Datalogix\GuardianTwoFactor\Tests\TestCase;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Auth\Authenticatable;
use Illuminate\Contracts\Auth\Authenticatable as AuthenticatableContract;
use Illuminate\Database\Eloquent\Model;
use PragmaRX\Google2FA\Google2FA;

class HasTwoFactorRequirementLogicTest extends TestCase
{
    protected function fortresses(): array
    {
        return [Fortress::make()->basic()->plugin(TwoFactorPlugin::make())];
    }

    public function test_requires_challenge_is_false_for_a_null_user(): void
    {
        $this->assertFalse(TwoFactorPlugin::get()->requiresTwoFactorChallenge(null));
    }

    public function test_requires_setup_is_false_for_a_null_user_when_required_on_login(): void
    {
        $fortress = Fortress::make()->basic()->plugin(TwoFactorPlugin::make(requireSetupOnLogin: true));
        Guardian::setCurrentFortress($fortress);

        $this->assertFalse(TwoFactorPlugin::get()->requiresTwoFactorSetup(null));
    }

    public function test_requires_setup_is_false_when_the_setup_feature_is_disabled(): void
    {
        $fortress = Fortress::make()->basic()->plugin(TwoFactorPlugin::make(setupRouteAction: false, requireSetupOnLogin: true));
        Guardian::setCurrentFortress($fortress);

        $this->assertFalse(TwoFactorPlugin::get()->requiresTwoFactorSetup($this->createUser()));
    }

    protected function enableTwoFactorFor($user): void
    {
        $this->actingAs($user);
        Guardian::markPasswordConfirmed();
        $setup = app(PrepareTwoFactorSetup::class)($user);
        $code = app(Google2FA::class)->getCurrentOtp($setup['secret']);
        app(EnableTwoFactor::class)($user, ['code' => $code]);
        $this->app['auth']->guard()->logout();
        session()->flush();
    }

    public function test_a_policy_not_requiring_two_factor_still_challenges_a_user_who_enabled_it(): void
    {
        $user = $this->createUser();
        $this->enableTwoFactorFor($user);

        $fortress = Fortress::make()->basic()->plugin(TwoFactorPlugin::make(requireWhen: fn ($user, $fortress, $isEnabled) => false));
        Guardian::setCurrentFortress($fortress);

        $this->assertTrue(TwoFactorPlugin::get()->requiresTwoFactorChallenge($user->fresh()));
    }

    public function test_a_policy_requiring_two_factor_sends_a_user_without_it_to_set_it_up(): void
    {
        $user = $this->createUser();

        $fortress = Fortress::make()->basic()->plugin(TwoFactorPlugin::make(requireWhen: fn ($user, $fortress, $isEnabled) => true));
        Guardian::setCurrentFortress($fortress);

        // There is no code to ask for yet, so a challenge could never be passed.
        $this->assertFalse(TwoFactorPlugin::get()->requiresTwoFactorChallenge($user));
        $this->assertTrue(TwoFactorPlugin::get()->requiresTwoFactorSetup($user));
    }

    public function test_a_policy_requiring_two_factor_challenges_a_user_with_it(): void
    {
        $user = $this->createUser();
        $this->enableTwoFactorFor($user);

        $fortress = Fortress::make()->basic()->plugin(TwoFactorPlugin::make(requireWhen: fn ($user, $fortress, $isEnabled) => true));
        Guardian::setCurrentFortress($fortress);

        $this->assertTrue(TwoFactorPlugin::get()->requiresTwoFactorChallenge($user->fresh()));
        $this->assertFalse(TwoFactorPlugin::get()->requiresTwoFactorSetup($user->fresh()));
    }

    public function test_a_policy_leaving_the_decision_does_not_require_setup(): void
    {
        $fortress = Fortress::make()->basic()->plugin(TwoFactorPlugin::make(requireWhen: fn ($user, $fortress, $isEnabled) => null));
        Guardian::setCurrentFortress($fortress);

        $this->assertFalse(TwoFactorPlugin::get()->requiresTwoFactorSetup($this->createUser()));
    }

    public function test_a_user_required_by_policy_signs_in_through_the_setup(): void
    {
        $user = $this->createUser(['password' => bcrypt('secret')]);

        $fortress = Fortress::make()->basic()->plugin(TwoFactorPlugin::make(requireWhen: fn ($user, $fortress, $isEnabled) => true));
        Guardian::setCurrentFortress($fortress);

        $this->assertEquals(AuthenticationFlowResult::pending('two-factor-setup'), app(Login::class)(['login' => $user->email, 'password' => 'secret']));
        $this->assertFalse(Guardian::isAuthenticated());
    }

    public function test_the_grace_period_never_skips_the_challenge_of_a_user_with_two_factor(): void
    {
        $user = $this->createUser();
        $this->enableTwoFactorFor($user);

        $fortress = Fortress::make()->basic()->plugin(TwoFactorPlugin::make(requireSetupOnLogin: true, gracePeriodDays: 7));
        Guardian::setCurrentFortress($fortress);

        $this->assertTrue(TwoFactorPlugin::get()->requiresTwoFactorChallenge($user->fresh()));
    }

    public function test_a_new_account_signs_in_without_the_required_setup_during_the_grace_period(): void
    {
        $user = $this->createUser();

        $fortress = Fortress::make()->basic()->plugin(TwoFactorPlugin::make(requireSetupOnLogin: true, gracePeriodDays: 7));
        Guardian::setCurrentFortress($fortress);

        $this->assertFalse(TwoFactorPlugin::get()->requiresTwoFactorSetup($user));

        $this->travel(8)->days();

        $this->assertTrue(TwoFactorPlugin::get()->requiresTwoFactorSetup($user));
    }

    public function test_the_grace_period_applies_to_the_setup_a_policy_requires_too(): void
    {
        $user = $this->createUser();

        $fortress = Fortress::make()->basic()->plugin(TwoFactorPlugin::make(requireWhen: fn () => true, gracePeriodDays: 7));
        Guardian::setCurrentFortress($fortress);

        $this->assertFalse(TwoFactorPlugin::get()->requiresTwoFactorSetup($user));
    }

    public function test_an_account_without_a_creation_date_has_no_grace_period(): void
    {
        $user = $this->createUser();
        $user->setRawAttributes([...$user->getAttributes(), 'created_at' => null]);

        $fortress = Fortress::make()->basic()->plugin(TwoFactorPlugin::make(requireSetupOnLogin: true, gracePeriodDays: 7));
        Guardian::setCurrentFortress($fortress);

        $this->assertTrue(TwoFactorPlugin::get()->requiresTwoFactorSetup($user));
    }

    public function test_the_setup_method_is_the_one_of_the_setup_of_that_user(): void
    {
        $user = $this->createUser();
        $other = $this->createUser();
        TwoFactorPlugin::get()->startTwoFactorSetup('a-secret-value', TwoFactorMethod::Email, $other);

        $this->assertSame(TwoFactorMethod::Email, TwoFactorPlugin::get()->getTwoFactorSetupMethod($other));
        $this->assertSame(TwoFactorPlugin::get()->getTwoFactorMethod(), TwoFactorPlugin::get()->getTwoFactorSetupMethod($user));
    }

    protected function requiringSetupOnLogin(): array
    {
        return [Fortress::make()->basic()->plugin(TwoFactorPlugin::make(requireSetupOnLogin: true))];
    }

    #[WithFortresses('requiringSetupOnLogin')]
    public function test_requires_setup_is_false_when_the_user_cannot_store_a_secret(): void
    {
        // No secret column and no storage contracts.
        $user = new class extends Model implements AuthenticatableContract
        {
            use Authenticatable;

            protected $table = 'two_factor_trusted_devices';

            protected $guarded = [];
        };

        $this->assertFalse(TwoFactorPlugin::get()->requiresTwoFactorSetup($user));
    }
}

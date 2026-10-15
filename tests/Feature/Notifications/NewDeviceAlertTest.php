<?php

namespace Datalogix\GuardianTwoFactor\Tests\Feature\Notifications;

use Datalogix\Guardian\Actions\SignUp;
use Datalogix\Guardian\Events\AccountEventRecorded;
use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Support\AuthenticationFlowResult;
use Datalogix\GuardianPluginKit\Enums\DeviceAccountEvent;
use Datalogix\GuardianPluginKit\Support\KnownDevices;
use Datalogix\GuardianPluginKit\Testing\Attributes\WithFortresses;
use Datalogix\GuardianPluginKit\Testing\Fixtures\User;
use Datalogix\GuardianTwoFactor\Tests\TestCase;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;
use Illuminate\Support\Facades\Event;
use Symfony\Component\HttpFoundation\Cookie;

class NewDeviceAlertTest extends TestCase
{
    protected function requiringTwoFactor(): array
    {
        $fortress = Fortress::make()->basic()->signUp()->emailVerification()->plugin(TwoFactorPlugin::make(requireSetupOnLogin: true));

        KnownDevices::trackWhen($fortress, 'test', fn () => true);

        return [$fortress];
    }

    protected function setUp(): void
    {
        parent::setUp();

        Event::fake([AccountEventRecorded::class]);
    }

    /**
     * Sends back the cookie queued by the last sign-in, like the browser would.
     */
    protected function fromTheSameBrowser(): void
    {
        $cookie = collect(app('cookie')->getQueuedCookies())->first(fn (Cookie $cookie) => str_ends_with($cookie->getName(), '_devices'));

        $this->app['request']->cookies->set($cookie->getName(), $cookie->getValue());
    }

    #[WithFortresses('requiringTwoFactor')]
    public function test_signing_up_through_a_required_two_factor_setup_is_not_a_new_device(): void
    {
        $result = app(SignUp::class)([
            'name' => 'Jane',
            'login' => 'jane@example.com',
            'password' => 'Secret-password-123',
            'password_confirmation' => 'Secret-password-123',
        ]);
        $this->assertEquals(AuthenticationFlowResult::pending('two-factor-setup'), $result);

        // The setup ends in a later request, where the user comes from the database.
        $this->fromTheSameBrowser();
        $this->assertTrue(TwoFactorPlugin::get()->completePendingTwoFactorSetupLogin());

        Event::assertNotDispatched(AccountEventRecorded::class, fn (AccountEventRecorded $event) => $event->event === DeviceAccountEvent::NewDevice);
        $this->assertNotNull(User::firstWhere('email', 'jane@example.com'));
    }
}

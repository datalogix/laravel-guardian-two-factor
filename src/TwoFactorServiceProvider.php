<?php

namespace Datalogix\GuardianTwoFactor;

use Datalogix\Guardian\Events\CollectingUserData;
use Datalogix\Guardian\Events\ForgettingUserData;
use Datalogix\Guardian\Events\LoggedIn;
use Datalogix\Guardian\Events\RevokingAccess;
use Datalogix\Guardian\Framework\Livewire\LivewireAdapter;
use Datalogix\Guardian\Guardian;
use Datalogix\Guardian\Support\Plugins\RegistersPluginFiles;
use Datalogix\GuardianTwoFactor\Enums\TwoFactorAccountEvent;
use Datalogix\GuardianTwoFactor\Http\Middleware\EnsureTwoFactorChallengeAccess;
use Datalogix\GuardianTwoFactor\Http\Middleware\EnsureTwoFactorSetupAccess;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TrustedDevices;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TwoFactorDataExport;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TwoFactorSessionFingerprint;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TwoFactorTrustedDeviceManager;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TwoFactorUser;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\ServiceProvider;
use Livewire\Livewire;

class TwoFactorServiceProvider extends ServiceProvider
{
    use RegistersPluginFiles;

    public function register(): void
    {
        $this->registerPluginFiles('guardian-two-factor', dirname(__DIR__));

        $this->app->scoped(TwoFactorUser::class);
        $this->app->scoped(TrustedDevices::class);

        Guardian::registerAccountEvents(TwoFactorAccountEvent::class);
    }

    public function boot(): void
    {
        if ($this->app->make(LivewireAdapter::class)->isInstalled()) {
            Livewire::addPersistentMiddleware([
                EnsureTwoFactorChallengeAccess::class,
                EnsureTwoFactorSetupAccess::class,
            ]);
        }

        Event::listen(RevokingAccess::class, function (RevokingAccess $event) {
            /** @var Model&Authenticatable $user */
            $user = $event->user;

            return app(TwoFactorTrustedDeviceManager::class)->revokeEverywhere($event->fortress, $user);
        });
        Event::listen(LoggedIn::class, fn (LoggedIn $event) => app(TwoFactorSessionFingerprint::class)->store($event->user, $event->fortress));
        Event::listen(CollectingUserData::class, TwoFactorDataExport::class);
        Event::listen(ForgettingUserData::class, function (ForgettingUserData $event): void {
            // Bearer tokens: a soft deleted user, which may be restored, must not come back trusted.
            if ($event->secretsOnly) {
                if ($event->user instanceof Authenticatable) {
                    app(TrustedDevices::class)->revokeEverywhere($event->user);
                }

                return;
            }

            app(TrustedDevices::class)->forget($event->user);
        });
    }
}

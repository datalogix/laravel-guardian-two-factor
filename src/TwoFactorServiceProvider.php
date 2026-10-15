<?php

namespace Datalogix\GuardianTwoFactor;

use Datalogix\Guardian\Events\ForgettingUserData;
use Datalogix\Guardian\Events\RevokingAccess;
use Datalogix\Guardian\Framework\Inertia\InertiaAdapter;
use Datalogix\Guardian\Framework\Livewire\LivewireAdapter;
use Datalogix\Guardian\Guardian;
use Datalogix\Guardian\Support\EventTypes;
use Datalogix\GuardianPluginKit\Events\CollectingUserData;
use Datalogix\GuardianTwoFactor\Enums\TwoFactorAccountEvent;
use Datalogix\GuardianTwoFactor\Http\Middleware\EnsureTwoFactorChallengeAccess;
use Datalogix\GuardianTwoFactor\Http\Middleware\EnsureTwoFactorSetupAccess;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TrustedDevices;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TwoFactorDataExport;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TwoFactorTrustedDeviceManager;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\TwoFactorUser;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\ServiceProvider;
use Livewire\Livewire;

class TwoFactorServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->mergeConfigFrom(__DIR__.'/../config/guardian-two-factor.php', 'guardian-two-factor');

        $this->app->scoped(TwoFactorUser::class);
        $this->app->scoped(TrustedDevices::class);

        $this->callAfterResolving(EventTypes::class, fn (EventTypes $types) => $types
            ->addAccountEvents(TwoFactorAccountEvent::class));
    }

    public function boot(): void
    {
        $this->publishes([
            __DIR__.'/../config/guardian-two-factor.php' => config_path('guardian-two-factor.php'),
        ], 'guardian-two-factor-config');

        // The tags of Guardian: publishing its migrations, views or pages publishes those of the plugin too.
        $this->publishesMigrations([
            __DIR__.'/../database/migrations' => database_path('migrations'),
        ], 'guardian-migrations');

        $this->loadViewsFrom(__DIR__.'/../resources/views', 'guardian');
        $this->publishes([
            __DIR__.'/../resources/views' => $this->app->resourcePath('views/vendor/guardian'),
        ], 'guardian-views');

        $pages = $this->app->resourcePath('js/pages/'.InertiaAdapter::DEFAULT_PREFIX);
        $this->publishes([__DIR__.'/../resources/js/vue' => $pages], 'guardian-inertia-vue');
        $this->publishes([__DIR__.'/../resources/js/react' => $pages], 'guardian-inertia-react');

        // Like Guardian's: its own folder, as the files of both would have the same names.
        $this->loadJsonTranslationsFrom(__DIR__.'/../resources/lang');
        $this->loadJsonTranslationsFrom($this->app->langPath('vendor/guardian-two-factor'));
        $this->publishes([
            __DIR__.'/../resources/lang' => $this->app->langPath('vendor/guardian-two-factor'),
        ], 'guardian-two-factor-lang');
        Guardian::registerPageLines(__DIR__.'/../resources/lines.json');

        // Rolling back finds them even once no fortress uses the plugin; the fortresses that do load them otherwise.
        if ((config('guardian.migrations') ?? true) && $this->app->runningConsoleCommand('migrate:rollback', 'migrate:reset', 'migrate:status')) {
            $this->loadMigrationsFrom([
                __DIR__.'/../database/migrations/2026_01_01_000000_add_two_factor_columns_to_users_table.php',
                __DIR__.'/../database/migrations/2026_01_01_000001_create_two_factor_trusted_devices_table.php',
            ]);
        }

        if ($this->app->make(LivewireAdapter::class)->isInstalled()) {
            Livewire::addPersistentMiddleware([
                EnsureTwoFactorChallengeAccess::class,
                EnsureTwoFactorSetupAccess::class,
            ]);
        }

        Event::listen(RevokingAccess::class, fn (RevokingAccess $event) => app(TwoFactorTrustedDeviceManager::class)->revokeEverywhere($event->fortress, $event->user));
        Event::listen(CollectingUserData::class, TwoFactorDataExport::class);
        Event::listen(ForgettingUserData::class, function (ForgettingUserData $event) {
            if (! $event->secretsOnly) {
                app(TrustedDevices::class)->forget($event->user);
            }
        });
    }
}

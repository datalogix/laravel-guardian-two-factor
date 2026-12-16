## Laravel Guardian Two-Factor

`datalogix/laravel-guardian-two-factor` adds two-factor authentication to a Guardian fortress: authenticator app, e-mail or SMS codes, recovery codes and trusted devices.

- Add it per fortress with `->plugin(TwoFactorPlugin::make(...))` and run `php artisan migrate` (it adds the `two_factor_*` columns to the users table and the `guardian_two_factor_trusted_devices` table). Add `two_factor_secret` and `two_factor_recovery_codes` to the `$hidden` of the user model.
- The fortress needs `passwordConfirmation()`, which every preset has.
- `method`: `totp` (default), `email` or `sms` (`TwoFactorMethod`); `email` throws a `TwoFactorConfigurationException` on a fortress with the e-mail login plugin. SMS goes through `laravel/vonage-notification-channel` when installed, or `sendSmsCodeUsing`; `phoneCountryCode` (or `GUARDIAN_TWO_FACTOR_PHONE_COUNTRY_CODE`) takes numbers typed without it.
- `requireSetupOnLogin: true` (or `requireWhen`, with `gracePeriodDays`) forces the setup; `rememberOnDevice: true` (with `rememberForDays`) trusts a browser.
- Users turn it on at `/two-factor/setup` (`TwoFactorPlugin::get()->getTwoFactorSetupUrl()`). The application's own logged-in routes get the required setup with Guardian's `getAuthenticatedMiddleware()`, or alone with `TwoFactorPlugin::get()->getTwoFactorSetupMiddleware()` (`null` without the setup page).
- Options of the pages are prefixed `twoFactorChallenge*` and `twoFactorSetup*` (like `twoFactorChallengeMaxAttempts`). Config: `guardian-two-factor-config` tag; see https://github.com/datalogix/laravel-guardian-two-factor/blob/main/docs/two-factor.md for limits, events and the user contracts.

@verbatim
```php
use Datalogix\Guardian\Guardian;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;

Fortress::make()->product()->default()->plugin(TwoFactorPlugin::make(method: 'totp', rememberOnDevice: true, requireSetupOnLogin: true));

Route::middleware(['web', ...Guardian::getAuthenticatedMiddleware()])->group(...);
```
@endverbatim

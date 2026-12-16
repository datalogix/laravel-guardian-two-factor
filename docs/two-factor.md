# Two-factor authentication

> A second factor for [Laravel Guardian](https://github.com/datalogix/laravel-guardian): authenticator app, e-mail or SMS codes, recovery codes and trusted devices.

## Installation

```bash
composer require datalogix/laravel-guardian-two-factor
php artisan migrate
```

The migration adds the two-factor columns to the users table; the table of the [trusted devices](#trusted-devices) comes with `rememberOnDevice: true`.

```php
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;

Fortress::make()->product()->default()->plugin(TwoFactorPlugin::make());
```

- The setup page needs the [password confirmation](https://github.com/datalogix/laravel-guardian/blob/main/docs/passwords.md#password-confirmation) of the fortress, which every preset has: turning two-factor on or off and making new recovery codes ask for the password first. Without it, a `PasswordConfirmationConfigurationException` is thrown.
- The setup page needs the challenge: `twoFactorChallenge: false` with the setup on throws a `TwoFactorConfigurationException`.
- `method: 'email'` can't be combined with [logging in by e-mail](#e-mail): it throws a `TwoFactorConfigurationException`.
- Users must be Eloquent models: the setup is refused for any other.
- Add `two_factor_secret` and `two_factor_recovery_codes` to the `$hidden` of your user models.
- Laravel Fortify uses the same column names with another format: if you use it, change them in `guardian-two-factor.columns` before migrating.

## How it works

Users turn it on at `/two-factor/setup` (`TwoFactorPlugin::get()->getTwoFactorSetupUrl()`), listed among the [pages of a logged-in user](https://github.com/datalogix/laravel-guardian/blob/main/docs/users.md#pages-of-a-logged-in-user). From then on, every way of logging in asks for a code at `/two-factor/challenge`: password, e-mail link, invitation or social account.

- **Other sessions**: turning it on, or changing the secret, logs the other sessions out on their next request and ends their "remember me". Turning it off keeps them. This is the `two-factor` [session check](https://github.com/datalogix/laravel-guardian/blob/main/docs/writing-plugins.md#logging-in), removed with `withoutSessionCheck('two-factor')`. Like every session check, it runs only on routes with Guardian's [`AuthenticateSession`](https://github.com/datalogix/laravel-guardian/blob/main/docs/users.md#sessions).
- **Password changes** end a pending challenge or setup, and revoke the trusted devices.
- **Social login**: an existing account is linked to the provider only once the second factor passes.
- **Other fortresses** of the same users share the secret, but only those with the plugin ask for the code: the others log in with the password alone.
- **Setup while logging in**: the recovery codes are shown, and logging in waits for the user to continue.
- **A user kept out** of the fortress after the password gets a 403 at the challenge, and the login is forgotten.
- **A login that proved two factors**, like a [passkey](https://github.com/datalogix/laravel-guardian-passkeys/blob/main/docs/passkeys.md), skips the challenge and the setup, even where it is required. It says so with `multi_factor` set to `true` in the context of its `LoginAttempt`.

## Methods

`method` is `totp` (authenticator app), `email` or `sms`, or a `TwoFactorMethod` case. Each user keeps the method they set up with: changing the option affects only the next setups.

Codes sent by e-mail or SMS have 6 digits, work once and are dropped after 5 wrong guesses. They are queued on `guardian.queues.codes` (see the [configuration of Guardian](https://github.com/datalogix/laravel-guardian/blob/main/docs/fortresses.md#configuration)). If sending fails, the setup is cancelled and the page tells the user; on logging in, the login doesn't start and the login form shows the error.

### E-mail

Codes go by `TwoFactorCodeNotification` to the address of the user, so the users table needs an `email` column. `sendEmailCodeUsing` sends them your own way instead.

It can't be combined with [logging in by e-mail](https://github.com/datalogix/laravel-guardian-email-login/blob/main/docs/email-login.md), as whoever reads the inbox would pass both factors: a fortress with both throws a `TwoFactorConfigurationException`. Only the `method` option is checked: users who set up e-mail codes before keep them, so have them set up another method before adding the e-mail login.

### SMS

```php
TwoFactorPlugin::make(
    method: 'sms',
    phoneCountryCode: '55',
    sendSmsCodeUsing: fn ($user, string $code, string $context, Fortress $fortress, string $recipient) => Twilio::send($recipient, $code),
)
```

- **Sending**: `sendSmsCodeUsing` when given; otherwise `laravel/vonage-notification-channel`, when installed, through `TwoFactorSmsCodeNotification`. With neither, no code is sent, the user sees an error, and what is missing is reported.
- **The number** is asked for on the setup page and kept in `two_factor_phone`, like `+5511999990000`, once its code confirms it. Users can change it later by confirming the new one. The secret, recovery codes and trusted devices stay. Turning two-factor off forgets it.
- **Without `+`**, a number is refused unless `phoneCountryCode` is set. For `1` and `55`, a number typed with the country code but no `+` is recognized by its length.
- **`resolveSmsRecipientUsing`** gives the number yourself: the page then asks for none. Without it, a user with no confirmed number gets the code on their `phone_number` or `phone` attribute.

## Limits

| What                          | Limit                                                                    | Turned off with                              |
| ----------------------------- | ------------------------------------------------------------------------ | -------------------------------------------- |
| Codes tried at the challenge  | 5 a minute per account and IP, and 20 wrong ones a day in all fortresses | `twoFactorChallengeMaxAttempts: false`       |
| Each action of the setup page | 5 a minute per account                                                   | `twoFactorSetupMaxAttempts: false`           |
| Codes sent on logging in      | 3 every 5 minutes and 10 a day per account                               | `twoFactorChallengeResendMaxAttempts: false` |
| Codes sent on setting it up   | The same per account and per number, and 30 every 5 minutes per IP       | `twoFactorSetupResendMaxAttempts: false`     |

Reaching the limit of the challenge records the `locked_out` [account event](https://github.com/datalogix/laravel-guardian/blob/main/docs/users.md#account-events) of Guardian. The daily limits are fixed. At the challenge, the minute counts per IP, so someone with the password trying from elsewhere doesn't lock the owner out; the day counts only the 6-digit codes, whatever the IP, so once someone uses it up the owner still logs in with a [recovery code](#recovery-codes). An authenticator code is never accepted twice, not even in another fortress.

## Recovery codes

Turning two-factor on makes 8 recovery codes, shown once. Each works once at the challenge, in place of a code, even past the [limit of the day](#limits). Users make new ones on the setup page, which replaces the old ones.

Until shown, the recovery codes and the secret of a started setup are kept encrypted in the session: one that can't be decrypted, like after a new `APP_KEY`, isn't shown, and the setup starts over.

## Trusted devices

With `rememberOnDevice: true`, which loads the migration of their table (run `php artisan migrate` after turning it on), the challenge offers to trust the browser, which skips the code for `rememberForDays`. Users revoke them on the setup page, and the application with:

```php
TwoFactorPlugin::get()->listTrustedTwoFactorDevices($user);
TwoFactorPlugin::get()->revokeTrustedTwoFactorDevice($user, $deviceId);
TwoFactorPlugin::get()->revokeAllTrustedTwoFactorDevices($user);
```

- They are revoked in every fortress by a new password, a new secret, turning two-factor off, [logging the user out everywhere](https://github.com/datalogix/laravel-guardian/blob/main/docs/users.md#logging-a-user-out-everywhere) and soft deleting the user.
- A browser keeps one trusted user per fortress: the last to trust it.
- `guardian:prune` deletes the expired ones, and the revoked ones after `prune.trusted_devices_days` (`--days=trusted-devices=N` overrides it once).

## Requiring it

```php
TwoFactorPlugin::make(requireSetupOnLogin: true, gracePeriodDays: 7)
TwoFactorPlugin::make(requireWhen: fn ($user, $fortress, bool $isEnabled) => $user->is_admin)
```

- Users it is required for set it up on logging in, and can't turn it off.
- `gracePeriodDays` counts from the `created_at` of the user: a model without timestamps gets no grace period.
- `requireWhen` gets `$isEnabled` as `false` when deciding whether to ask for the setup, and `true` when deciding whether it may be turned off. It never waives the challenge of a user who has two-factor on.
- Open sessions are sent to the setup by the logged-in pages, `authenticatedRoutes()` and the routes with [`getAuthenticatedMiddleware()`](https://github.com/datalogix/laravel-guardian/blob/main/docs/users.md#routes-of-the-application). Next to a plain `auth`, add `TwoFactorPlugin::get()->getTwoFactorSetupMiddleware()` (`null` when the setup page is off).
- `requiresTwoFactorSetup($user)` tells whether a user must set it up now, and `isTwoFactorRequiredFor($user)` whether they may not turn it off.

## Keeping the secret elsewhere

Implement these contracts on the user model. With both of a pair, the migration skips that column.

| Contract                               | Methods                                                               |
| -------------------------------------- | --------------------------------------------------------------------- |
| `TwoFactorAuthenticatable`             | `hasTwoFactorEnabled($fortress)`, `getTwoFactorSecret($fortress)`     |
| `CanManageTwoFactorAuthentication`     | `saveTwoFactorSecret($fortress, $secret)`, with `null` to turn it off |
| `TwoFactorRecoveryCodeAuthenticatable` | `getTwoFactorRecoveryCodes($fortress)`                                |
| `CanManageTwoFactorRecoveryCodes`      | `saveTwoFactorRecoveryCodes($fortress, $codes)`                       |

- The secret comes with its method in front (`totp:...`) and **not encrypted**: encrypt it yourself. The recovery codes come hashed.
- Read the recovery codes from the model or from where they are kept, never from a longer-lived cache: a used code could work again. See `guardian.cache_store` in the [configuration of Guardian](https://github.com/datalogix/laravel-guardian/blob/main/docs/fortresses.md#configuration).

## Options

| Option                                      | Default |                                                                                                                                                             |
| ------------------------------------------- | ------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `twoFactorChallenge`, `twoFactorChallenge*` | `true`  | The challenge page; its prefix takes [the options of a page](https://github.com/datalogix/laravel-guardian/blob/main/docs/plugins.md#the-options-of-a-page) |
| `twoFactorChallengeMaxAttempts`             | `5`     | Codes tried a minute per account and IP, or `false` (see [limits](#limits))                                                                                 |
| `twoFactorSetup`, `twoFactorSetup*`         | `true`  | The setup page, with the same options; on only with the challenge                                                                                           |
| `twoFactorSetupMaxAttempts`                 | `5`     | Each action of the setup page, a minute per account, or `false`                                                                                             |
| `method`                                    | `totp`  | `totp`, `email` or `sms`, for new setups ([methods](#methods))                                                                                              |
| `twoFactorChallengeExpireSeconds`           | `600`   | How long the challenge and its code last, or `false`                                                                                                        |
| `twoFactorSetupExpireSeconds`               | `600`   | How long a started setup lasts, or `false`                                                                                                                  |
| `twoFactorChallengeResendMaxAttempts`       | `3`     | Codes sent on logging in, per window, or `false`                                                                                                            |
| `twoFactorChallengeResendDecaySeconds`      | `300`   | That window, at least 1 second                                                                                                                              |
| `twoFactorSetupResendMaxAttempts`           | `3`     | Codes sent on setting it up, per window, or `false`                                                                                                         |
| `twoFactorSetupResendDecaySeconds`          | `300`   | That window, at least 1 second                                                                                                                              |
| `rememberOnDevice`                          | `false` | Offers to trust the browser ([trusted devices](#trusted-devices))                                                                                           |
| `rememberForDays`                           | `30`    | How long a browser is trusted                                                                                                                               |
| `requireSetupOnLogin`                       | `false` | Requires two-factor of every user ([requiring it](#requiring-it))                                                                                           |
| `requireWhen`                               | `null`  | Requires it of some users: `fn ($user, $fortress, bool $isEnabled): bool`                                                                                   |
| `gracePeriodDays`                           | `null`  | Days after its `created_at` an account may log in without the required setup                                                                                |
| `sendEmailCodeUsing`                        | `null`  | Sends the e-mail in place of `TwoFactorCodeNotification`: `fn ($user, $code, $context, $fortress, $email)`                                                  |
| `sendSmsCodeUsing`                          | `null`  | Sends the SMS, in place of Vonage: `fn ($user, $code, $context, $fortress, $recipient)`                                                                     |
| `resolveSmsRecipientUsing`                  | `null`  | Gives the number: `fn ($user, $fortress): ?string`                                                                                                          |
| `phoneCountryCode`                          | `null`  | Calling code of the numbers typed without `+`, like `55`; `phone_country_code` when `null`                                                                  |
| `failuresAlert`                             | `5`     | Failed verifications within an hour that record `two_factor_failures`, or `false` (or `0`)                                                                  |

`$context` is `challenge` or `setup`.

While logging in, the challenge and the setup also end after the [`authenticationStepTimeoutSeconds()`](https://github.com/datalogix/laravel-guardian/blob/main/docs/writing-plugins.md#logging-in) of the fortress, 15 minutes by default: raise it too for a longer time, or for `false`.

## Pages

| Key                    | Path                   | Route name                  | Livewire component   | Inertia page                  | URL helper                   |
| ---------------------- | ---------------------- | --------------------------- | -------------------- | ----------------------------- | ---------------------------- |
| `two-factor-setup`     | `two-factor/setup`     | `auth.two-factor.setup`     | `TwoFactorSetup`     | `Guardian/TwoFactorSetup`     | `getTwoFactorSetupUrl()`     |
| `two-factor-challenge` | `two-factor/challenge` | `auth.two-factor.challenge` | `TwoFactorChallenge` | `Guardian/TwoFactorChallenge` | `getTwoFactorChallengeUrl()` |

The setup page turns two-factor on and off, changes the number and makes new recovery codes. It is listed among the [pages of a logged-in user](https://github.com/datalogix/laravel-guardian/blob/main/docs/users.md#pages-of-a-logged-in-user) as "Two-factor authentication", at order 30. The challenge asks for the code while logging in.

## Events

In `Datalogix\GuardianTwoFactor\Events`, each with the `fortress` and the `user`:

| Event                                   | When                                                                                                                                                                                                              |
| --------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `TwoFactorEnabled`, `TwoFactorDisabled` | Turned on or off                                                                                                                                                                                                  |
| `TwoFactorChallengeSucceeded`           | The challenge passed, with `usedRecoveryCode`                                                                                                                                                                     |
| `TwoFactorChallengeFailed`              | With the `reason`: `invalid-code`, `rate-limited`, or `not-pending` when the user was deleted or changed password meanwhile. `user` is `null` when the pending user is gone. An expired challenge dispatches none |
| `TwoFactorRecoveryCodeUsed`             | A recovery code passed the challenge                                                                                                                                                                              |
| `TwoFactorRecoveryCodesRegenerated`     | New recovery codes, with their `count`                                                                                                                                                                            |
| `TwoFactorTrustedDeviceRemembered`      | A browser was trusted, with its `deviceId`                                                                                                                                                                        |
| `TwoFactorTrustedDeviceRevoked`         | One was revoked, with its `deviceId`                                                                                                                                                                              |
| `AllTwoFactorTrustedDevicesRevoked`     | All were revoked, with their `count`                                                                                                                                                                              |

## Account events

| Value                                    | Case                                | Security event | Details                                         |
| ---------------------------------------- | ----------------------------------- | -------------- | ----------------------------------------------- |
| `two_factor_enabled`                     | `TwoFactorEnabled`                  | Yes            |                                                 |
| `two_factor_disabled`                    | `TwoFactorDisabled`                 | Yes            |                                                 |
| `two_factor_phone_changed`               | `TwoFactorPhoneChanged`             | Yes            | `from` (when there was one) and `to`, masked    |
| `two_factor_recovery_codes_regenerated`  | `TwoFactorRecoveryCodesRegenerated` | Yes            |                                                 |
| `two_factor_recovery_code_used`          | `TwoFactorRecoveryCodeUsed`         | Yes            | `count` left; links to new ones when 2 or fewer |
| `two_factor_failures`                    | `TwoFactorFailures`                 | Yes            | `count`                                         |
| `two_factor_challenge_failed`            | `TwoFactorChallengeFailed`          | No             |                                                 |
| `two_factor_trusted_device_revoked`      | `TwoFactorTrustedDeviceRevoked`     | No             |                                                 |
| `all_two_factor_trusted_devices_revoked` | `AllTwoFactorTrustedDevicesRevoked` | No             | `count`                                         |

All are `TwoFactorAccountEvent` cases, kept by default but `two_factor_failures` (each failure is already kept; the [activity plugin](https://github.com/datalogix/laravel-guardian-activity/blob/main/docs/activity.md#options) keeps it with `only`), and the security events are sent by default: see [account events](https://github.com/datalogix/laravel-guardian/blob/main/docs/users.md#account-events) and [security events](https://github.com/datalogix/laravel-guardian/blob/main/docs/users.md#security-events). The [notifications plugin](https://github.com/datalogix/laravel-guardian-notifications/blob/main/docs/notifications.md) sends them to the user.

A login records how the second factor passed in its `two_factor` detail: `totp`, `email`, `sms`, `recovery_code`, or `setup` when it was set up while logging in. The data export gets a `two-factor` section with the status, the number and the trusted devices, never the secret nor the codes. Deleting a user deletes its trusted devices (see [deleted users](https://github.com/datalogix/laravel-guardian/blob/main/docs/users.md#deleted-users)).

## Notifications

| Notification                   | Sent when                                                     | Constructor                       | Queue                   |
| ------------------------------ | ------------------------------------------------------------- | --------------------------------- | ----------------------- |
| `TwoFactorCodeNotification`    | A code goes by e-mail, without `sendEmailCodeUsing`           | `string $code`, `string $context` | `guardian.queues.codes` |
| `TwoFactorSmsCodeNotification` | A code goes by SMS through Vonage, without `sendSmsCodeUsing` | `string $code`, `string $context` | `guardian.queues.codes` |

To change one, see [changing a notification](https://github.com/datalogix/laravel-guardian/blob/main/docs/plugins.md#changing-a-notification).

## Configuration

| Key (`guardian-two-factor.*`) | Default                               |                                                                                                                                                                                         |
| ----------------------------- | ------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `totp_issuer`                 | `null`                                | Name shown in authenticator apps (`GUARDIAN_TOTP_ISSUER`); `app.name` when `null`                                                                                                       |
| `phone_country_code`          | `null`                                | `phoneCountryCode` of every fortress (`GUARDIAN_TWO_FACTOR_PHONE_COUNTRY_CODE`); the [br plugin](https://github.com/datalogix/laravel-guardian-br/blob/main/docs/br.md) sets it to `55` |
| `prune.trusted_devices_days`  | `30`                                  | Days the revoked trusted devices are kept (`GUARDIAN_PRUNE_TRUSTED_DEVICES_DAYS`)                                                                                                       |
| `tables.trusted_devices`      | `guardian_two_factor_trusted_devices` | Don't rename it after migrating                                                                                                                                                         |
| `columns.secret`              | `two_factor_secret`                   | The secret, encrypted                                                                                                                                                                   |
| `columns.recovery_codes`      | `two_factor_recovery_codes`           | The recovery codes, hashed                                                                                                                                                              |
| `columns.confirmed_at`        | `two_factor_confirmed_at`             | When it was turned on                                                                                                                                                                   |
| `columns.phone`               | `two_factor_phone`                    | The confirmed number                                                                                                                                                                    |

## Publishing

It publishes with [the tags of Guardian](https://github.com/datalogix/laravel-guardian/blob/main/docs/plugins.md#publishing), plus `guardian-two-factor-config` and `guardian-two-factor-lang`.

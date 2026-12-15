# Two-factor authentication

> A second factor for [Laravel Guardian](https://github.com/datalogix/laravel-guardian/blob/main/docs/introduction.md): authenticator app, e-mail or SMS codes, recovery codes and trusted devices.

## Installation

```bash
composer require datalogix/laravel-guardian-two-factor
php artisan migrate
```

```php
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;

Fortress::make()->product()->default()->plugin(TwoFactorPlugin::make());
```

- The fortress needs `passwordConfirmation()`, which every preset has: turning two-factor on or off and making new recovery codes ask for the password first.
- Users must be Eloquent models: the setup is refused for any other.
- Add `two_factor_secret` and `two_factor_recovery_codes` to the `$hidden` of your user models.
- Laravel Fortify uses the same column names with another format: if you use it, change them in `guardian-two-factor.columns` before migrating.

## How it works

Users turn it on at `/two-factor/setup` (`TwoFactorPlugin::get()->getTwoFactorSetupUrl()`), listed among the [pages of a logged-in user](https://github.com/datalogix/laravel-guardian/blob/main/docs/users.md#pages-of-a-logged-in-user). From then on, every way of logging in asks for a code at `/two-factor/challenge`: password, e-mail link, invitation or social account.

- **Other sessions**: turning it on, or changing the secret, logs the other sessions out on their next request and ends their "remember me". Turning it off keeps them. This is the `two-factor` [session check](https://github.com/datalogix/laravel-guardian/blob/main/docs/writing-plugins.md#logging-in), removed with `withoutSessionCheck('two-factor')`. It needs Guardian's `AuthenticateSession` middleware on your own logged-in routes.
- **Password changes** end a pending challenge or setup, and revoke the trusted devices.
- **Social login**: an existing account is linked to the provider only once the second factor passes.
- **Other fortresses** of the same users share the secret, but only those with the plugin ask for the code: the others log in with the password alone.
- **Setup while logging in**: the recovery codes are shown, and logging in waits for the user to continue.
- **A user kept out** of the fortress after the password gets a 403 at the challenge, and the login is forgotten.
- **A login that proved two factors**, like a [passkey](https://github.com/datalogix/laravel-guardian-passkeys/blob/main/docs/passkeys.md), skips the challenge and the setup, even where it is required. It says so with `multi_factor` set to `true` in the context of its `LoginAttempt`.

## Methods

`method` is `totp` (authenticator app), `email` or `sms`, or a `TwoFactorMethod` case. Each user keeps the method they set up with: changing the option affects only the next setups.

Codes sent by e-mail or SMS have 6 digits, work once and are dropped after 5 wrong guesses. They are queued on `guardian.queues.codes`: use a queue that slower jobs don't hold up. If sending fails, the setup is cancelled and the page tells the user.

### E-mail

Codes go to the address of the user, so the users table needs an `email` column. Don't combine it with [logging in by e-mail](https://github.com/datalogix/laravel-guardian-email-login/blob/main/docs/email-login.md): whoever reads the inbox would pass both factors.

### SMS

```php
TwoFactorPlugin::make(
    method: 'sms',
    phoneCountryCode: '55',
    sendSmsCodeUsing: fn ($user, string $code, string $context, Fortress $fortress, string $recipient) => Twilio::send($recipient, $code),
)
```

- **Sending** uses `laravel/vonage-notification-channel` when installed. Without it, `sendSmsCodeUsing` is required: otherwise no code is sent, the user sees an error, and what is missing goes to the log.
- **The number** is asked for on the setup page and kept in `two_factor_phone`, like `+5511999990000`, once its code confirms it. Users can change it later by confirming the new one. The secret, recovery codes and trusted devices stay. Turning two-factor off forgets it.
- **Without `+`**, a number is refused unless `phoneCountryCode` is set. For `1` and `55`, a number typed with the country code but no `+` is recognized by its length.
- **`resolveSmsRecipientUsing`** gives the number yourself: the page then asks for none. Without it, a user with no confirmed number gets the code on their `phone_number` or `phone` attribute.

## Limits

| What                          | Limit                                                              | Turned off with                              |
| ----------------------------- | ------------------------------------------------------------------ | -------------------------------------------- |
| Codes tried at the challenge  | 5 a minute per account, and 20 wrong ones a day in all fortresses  | `twoFactorChallengeMaxAttempts: false`       |
| Each action of the setup page | 5 a minute per account                                             | `twoFactorSetupMaxAttempts: false`           |
| Codes sent on logging in      | 3 every 5 minutes and 10 a day per account                         | `twoFactorChallengeResendMaxAttempts: false` |
| Codes sent on setting it up   | The same per account and per number, and 30 every 5 minutes per IP | `twoFactorSetupResendMaxAttempts: false`     |

The daily limits are fixed. An authenticator code is never accepted twice, not even in another fortress.

## Recovery codes

Turning two-factor on makes 8 recovery codes, shown once. Each works once at the challenge, in place of a code. Users make new ones on the setup page, which replaces the old ones.

## Trusted devices

With `rememberOnDevice: true`, the challenge offers to trust the browser, which skips the code for `rememberForDays`. Users revoke them on the setup page, and the application with:

```php
TwoFactorPlugin::get()->listTrustedTwoFactorDevices($user);
TwoFactorPlugin::get()->revokeTrustedTwoFactorDevice($user, $deviceId);
TwoFactorPlugin::get()->revokeAllTrustedTwoFactorDevices($user);
```

- They are revoked in every fortress by a new password, a new secret, turning two-factor off, [logging the user out everywhere](https://github.com/datalogix/laravel-guardian/blob/main/docs/users.md#logging-a-user-out-everywhere) and soft deleting the user.
- A browser keeps one trusted user per fortress: the last to trust it.
- `guardian:prune` deletes the expired ones, and the revoked ones after 30 days (`--days=trusted-devices=N` overrides it once).

## Requiring it

```php
TwoFactorPlugin::make(requireSetupOnLogin: true, gracePeriodDays: 7)
TwoFactorPlugin::make(requireWhen: fn ($user, $fortress, bool $isEnabled) => $user->is_admin)
```

- Users it is required for set it up on logging in, and can't turn it off.
- `requireWhen` gets `$isEnabled` as `false` when deciding whether to ask for the setup, and `true` when deciding whether it may be turned off. It never waives the challenge of a user who has two-factor on.
- Open sessions are sent to the setup by the logged-in pages and `authenticatedRoutes()`. Add `TwoFactorPlugin::get()->getTwoFactorSetupMiddleware()` to your own routes (`null` when the setup page is off).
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
- Read the recovery codes from the model or from where they are kept, never from a longer-lived cache: a used code could work again. `guardian.cache_store` must support atomic locks and be shared by every server.

## Options

| Option                                 | Default | Description                                                                                |
| -------------------------------------- | ------- | ------------------------------------------------------------------------------------------ |
| `method`                               | `totp`  | `totp`, `email` or `sms`, for new setups                                                   |
| `twoFactorChallengeExpireSeconds`      | `600`   | How long the challenge and its code last, or `false`                                       |
| `twoFactorSetupExpireSeconds`          | `600`   | How long a started setup lasts, or `false`                                                 |
| `twoFactorChallengeResendMaxAttempts`  | `3`     | Codes sent on logging in, per window, or `false`                                           |
| `twoFactorChallengeResendDecaySeconds` | `300`   | That window, at least 1 second                                                             |
| `twoFactorSetupResendMaxAttempts`      | `3`     | Codes sent on setting it up, per window, or `false`                                        |
| `twoFactorSetupResendDecaySeconds`     | `300`   | That window, at least 1 second                                                             |
| `rememberOnDevice`                     | `false` | Offers to trust the browser                                                                |
| `rememberForDays`                      | `30`    | How long a browser is trusted                                                              |
| `requireSetupOnLogin`                  | `false` | Requires two-factor of every user                                                          |
| `requireWhen`                          | `null`  | Requires it of some users: `fn ($user, $fortress, bool $isEnabled): bool`                  |
| `gracePeriodDays`                      | `null`  | Days after its creation an account may log in without the required setup                   |
| `sendEmailCodeUsing`                   | `null`  | Sends the e-mail: `fn ($user, $code, $context, $fortress, $email)`                         |
| `sendSmsCodeUsing`                     | `null`  | Sends the SMS: `fn ($user, $code, $context, $fortress, $recipient)`                        |
| `resolveSmsRecipientUsing`             | `null`  | Gives the number: `fn ($user, $fortress): ?string`                                         |
| `phoneCountryCode`                     | `null`  | Calling code of the numbers typed without `+`, like `55`; the config key below when `null` |
| `failuresAlert`                        | `5`     | Failed verifications within an hour that record `two_factor_failures`, or `false`          |

`$context` is `challenge` or `setup`.

While logging in, the challenge and the setup also end after the [`authenticationStepTimeoutSeconds()`](https://github.com/datalogix/laravel-guardian/blob/main/docs/writing-plugins.md#logging-in) of the fortress, 15 minutes by default: raise it too for a longer time, or for `false`.

`twoFactorChallenge: false` and `twoFactorSetup: false` turn the pages off; the setup can't be on without the challenge. `twoFactorChallengeRouteSlug`, `twoFactorSetupLayout`...: see [the options of a page](https://github.com/datalogix/laravel-guardian/blob/main/docs/plugins.md#the-options-of-a-page). Both have them all.

| Config (`guardian-two-factor.*`) | Environment variable                     | Default                               | Description                                                                                                                       |
| -------------------------------- | ---------------------------------------- | ------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------- |
| `totp_issuer`                    | `GUARDIAN_TOTP_ISSUER`                   | `null`                                | Name shown in authenticator apps; `app.name` when `null`                                                                          |
| `phone_country_code`             | `GUARDIAN_TWO_FACTOR_PHONE_COUNTRY_CODE` | `null`                                | `phoneCountryCode` of every fortress; [br](https://github.com/datalogix/laravel-guardian-br/blob/main/docs/br.md) sets it to `55` |
| `prune.trusted_devices_days`     | `GUARDIAN_PRUNE_TRUSTED_DEVICES_DAYS`    | `30`                                  | Days the revoked trusted devices are kept                                                                                         |
| `tables.trusted_devices`         |                                          | `guardian_two_factor_trusted_devices` | Don't rename it after migrating                                                                                                   |
| `columns.secret`                 |                                          | `two_factor_secret`                   | The secret, encrypted                                                                                                             |
| `columns.recovery_codes`         |                                          | `two_factor_recovery_codes`           | The recovery codes, hashed                                                                                                        |
| `columns.confirmed_at`           |                                          | `two_factor_confirmed_at`             | When it was turned on                                                                                                             |
| `columns.phone`                  |                                          | `two_factor_phone`                    | The confirmed number                                                                                                              |

## Pages

| Key                    | Livewire component   | Inertia page                  |
| ---------------------- | -------------------- | ----------------------------- |
| `two-factor-setup`     | `TwoFactorSetup`     | `Guardian/TwoFactorSetup`     |
| `two-factor-challenge` | `TwoFactorChallenge` | `Guardian/TwoFactorChallenge` |

Both have the [slots](https://github.com/datalogix/laravel-guardian/blob/main/docs/writing-plugins.md#features-and-pages) `{page}.top`, `{page}.before` and `{page}.after`.

## Events

In `Datalogix\GuardianTwoFactor\Events`, each with the `fortress` and the `user`:

| Event                                   | When                                                                                                                                                                                 |
| --------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `TwoFactorEnabled`, `TwoFactorDisabled` | Turned on or off                                                                                                                                                                     |
| `TwoFactorChallengeSucceeded`           | The challenge passed, with `usedRecoveryCode`                                                                                                                                        |
| `TwoFactorChallengeFailed`              | With the `reason`: `invalid-code`, `rate-limited`, or `not-pending` when the user was deleted or changed password meanwhile (`user` is `null`). An expired challenge dispatches none |
| `TwoFactorRecoveryCodeUsed`             | A recovery code passed the challenge                                                                                                                                                 |
| `TwoFactorRecoveryCodesRegenerated`     | New recovery codes, with their `count`                                                                                                                                               |
| `TwoFactorTrustedDeviceRemembered`      | A browser was trusted, with its `deviceId`                                                                                                                                           |
| `TwoFactorTrustedDeviceRevoked`         | One was revoked, with its `deviceId`                                                                                                                                                 |
| `AllTwoFactorTrustedDevicesRevoked`     | All were revoked, with their `count`                                                                                                                                                 |

## Account events

`TwoFactorAccountEvent` cases, kept by the [activity plugin](https://github.com/datalogix/laravel-guardian-activity/blob/main/docs/activity.md). The [security events](https://github.com/datalogix/laravel-guardian/blob/main/docs/users.md#security-events) are also sent to the user by the [notifications plugin](https://github.com/datalogix/laravel-guardian-notifications/blob/main/docs/notifications.md).

| Value                                       | Security event | Details                                           |
| ------------------------------------------- | -------------- | ------------------------------------------------- |
| `two_factor_enabled`, `two_factor_disabled` | Yes            |                                                   |
| `two_factor_phone_changed`                  | Yes            | `from` (when there was one) and `to`, masked      |
| `two_factor_recovery_codes_regenerated`     | Yes            |                                                   |
| `two_factor_recovery_code_used`             | Yes            | `count` left; links to new ones when 2 or fewer   |
| `two_factor_failures`                       | Yes            | `count`; kept in the activity only when asked for |
| `two_factor_challenge_failed`               | No             |                                                   |
| `two_factor_trusted_device_revoked`         | No             |                                                   |
| `all_two_factor_trusted_devices_revoked`    | No             | `count`                                           |

A login records how the second factor passed in its `two_factor` detail. The data export gets a `two-factor` section with the status, the number and the trusted devices, never the secret nor the codes. Deleting a user deletes its trusted devices.

## Notifications

| Notification                   | Sent by             |
| ------------------------------ | ------------------- |
| `TwoFactorCodeNotification`    | E-mail              |
| `TwoFactorSmsCodeNotification` | SMS, through Vonage |

To change one, see [changing a notification](https://github.com/datalogix/laravel-guardian/blob/main/docs/plugins.md#changing-a-notification).

## Documentation

- [Using a plugin](https://github.com/datalogix/laravel-guardian/blob/main/docs/plugins.md#using-a-plugin)
- [Publishing](https://github.com/datalogix/laravel-guardian/blob/main/docs/plugins.md#publishing): the tags of this plugin are `guardian-two-factor-config` and `guardian-two-factor-lang`

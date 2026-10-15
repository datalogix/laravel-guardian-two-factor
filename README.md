# Laravel Guardian Two-Factor

> Two-factor authentication for [Laravel Guardian](https://github.com/datalogix/laravel-guardian): authenticator app, e-mail or SMS codes, recovery codes and trusted devices.

## Installation

```bash
composer require datalogix/laravel-guardian-two-factor
```

Add the plugin to each fortress that asks for a second factor, and run the migrations:

```php
use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Guardian;
use Datalogix\GuardianTwoFactor\TwoFactorPlugin;

Guardian::registerFortress(Fortress::make()->product()->default()->plugin(TwoFactorPlugin::make()));
```

```bash
php artisan migrate
```

Its options are the named arguments of `make()`:

```php
use Datalogix\GuardianTwoFactor\Enums\TwoFactorMethod;

TwoFactorPlugin::make(method: TwoFactorMethod::Email, rememberOnDevice: true)
```

`TwoFactorPlugin::get()` is the plugin of the current fortress, and `TwoFactorPlugin::for($fortress)` the one of a given fortress. `configure()` changes its options later, with the same arguments: only those passed change.

It needs `passwordConfirmation()`, which every preset of Guardian has: turning two-factor on or off and making new recovery codes ask for the password first.

Users turn it on at `/two-factor/setup` (`TwoFactorPlugin::get()->twoFactorSetupUrl()`), which also lists their recovery codes and trusted devices, and is listed among the [pages of a signed-in user](https://github.com/datalogix/laravel-guardian/blob/main/docs/users.md#pages-of-a-signed-in-user) (`Guardian::getSignedInPages()`). Once it is on, signing in asks for a code at `/two-factor/challenge` (`twoFactorChallengeUrl()`), whatever the way: password, sign-in link, invitation or provider. Turning it on signs the other sessions out, and turning it on again over a secret the user already had revokes their [trusted devices](#trusted-devices) in every fortress.

Starting the challenge drops any two-factor setup or social sign-up left pending in the browser. A user the fortress [keeps out](https://github.com/datalogix/laravel-guardian/blob/main/docs/fortresses.md#who-can-sign-in) since the password gets a 403 at the challenge, instead of being signed in.

For a signed-in user, the setup page asks for what the other signed-in pages ask for, such as a verified e-mail; not right after a setup finished while signing in, so the recovery codes stay on screen until they continue.

## With the other features of Guardian

- **Other ways of signing in**: those of other plugins, like a link sent by e-mail or an accepted invitation, still ask for the setup or the code, as the second factor is an authentication step that runs whatever the way.
- **Social login**: when an existing account signing in with a provider has two-factor authentication, or must set it up, the provider is linked to it (or its tokens and e-mail updated) only once the code or the setup succeeds, and only then is the security event recorded: abandoning the challenge links nothing.
- **Passwords**: changing or resetting the password ends a pending challenge or setup, and revokes the [trusted devices](#trusted-devices), so they must pass the two-factor again.
- **Sessions**: turning two-factor on signs the other sessions of the user out, in every fortress.
- **Signing a user out everywhere** (`Guardian::signOutEverywhere()`, `guardian:sign-out`) revokes the trusted devices too.
- **Account activity**: the failed verifications, the trusted devices revoked and the [security events](#security-events) are recorded (`AccountEventRecorded`), kept in the account activity when the activity plugin is installed; a sign-in says how the second factor was passed.
- **Data export**: the data export of a user gets the two-factor status (whether it is on, the method, since when and how many recovery codes are left) and the trusted devices, never the secret nor the recovery codes.
- **Deleted users**: their trusted devices go with them.

## Methods

`method` is the one new setups use: `totp` (authenticator app, the default), `email` or `sms`, as a `TwoFactorMethod` case or its value. Any other value throws a `TwoFactorConfigurationException`. Each user keeps the method they set up with, so changing it later only affects the next setups:

```php
TwoFactorPlugin::make(method: 'sms')
```

The authenticator apps show the name of `guardian-two-factor.totp_issuer` (`GUARDIAN_TOTP_ISSUER`) next to the account, or `app.name` without it. Changing it only affects the codes set up after.

### By e-mail or SMS

Each code has 6 digits and works once. It is kept hashed, and dropped after 5 wrong guesses. Recovery codes typed at the challenge don't count as wrong guesses of the code sent. The codes are queued on `guardian.queues.codes`: use a queue slower jobs don't hold up, or the `sync` connection.

E-mail codes go to the address of the user. On a fortress that also signs in with a link sent by e-mail, both reach the same inbox: whoever reads it signs in without the password nor a second factor. Prefer another method there. To send them yourself:

```php
use Datalogix\Guardian\Fortress;
use Illuminate\Support\Facades\Mail;

TwoFactorPlugin::make(method: 'email', sendEmailCodeUsing: function ($user, string $code, string $context, Fortress $fortress, string $email) {
    Mail::to($email)->send(new AcmeCode($code));
})
```

`$context` is `challenge` on signing in, or `setup` while turning it on. Otherwise they are sent with `TwoFactorCodeNotification` and `TwoFactorSmsCodeNotification`, which get the `$code` and the `$context`: bind a subclass of your own to change them.

SMS codes go to the `phone_number` or `phone` attribute of the user, through Laravel's Vonage channel when it is installed. Without it, SMS needs `sendSmsCodeUsing`. `resolveSmsRecipientUsing` picks another number:

```php
use Datalogix\Guardian\Fortress;

TwoFactorPlugin::make(
    method: 'sms',
    sendSmsCodeUsing: fn ($user, string $code, string $context, Fortress $fortress, string $recipient) => Twilio::send($recipient, $code),
    resolveSmsRecipientUsing: fn ($user, Fortress $fortress) => $user->mobile,
)
```

Without an address or number, sending throws a `TwoFactorDeliveryException`.

## Limits

Each account gets 5 attempts a minute at the challenge (`challengeMaxAttempts`), and 20 wrong codes a day: signing in doesn't start the day over. The daily cap is fixed, and `challengeMaxAttempts: false` turns both off. Every code sent by e-mail or SMS on signing in, and on asking for it again, counts against one limit: 3 every 5 minutes (`challengeResendMaxAttempts`, `challengeResendDecaySeconds`), and 10 a day, as each SMS costs and whoever knows the password could keep sending them. The daily cap is fixed, and `challengeResendMaxAttempts: false` turns both off. The codes sent while turning it on have a limit of their own, with the same numbers (`setupResendMaxAttempts`, `setupResendDecaySeconds`). `false` turns a limit off:

```php
TwoFactorPlugin::make(challengeResendMaxAttempts: 5, challengeResendDecaySeconds: 600, setupResendMaxAttempts: 5)
```

A code is never accepted twice: an authenticator code used in one fortress doesn't work in another, as they share the secret.

The challenge lasts 10 minutes after the password (`challengeExpireSeconds`), and so does the code it sent. The setup lasts 10 minutes too (`setupExpireSeconds`). Both end as soon as the password changes, so a reset also stops whoever was signing in with the old one. Both take seconds, or `false` for no limit:

```php
TwoFactorPlugin::make(challengeExpireSeconds: 300, setupExpireSeconds: 900)
```

## Recovery codes

Turning two-factor on makes 8 recovery codes, shown once. Each one works once at the challenge, in place of a code, for a user who lost the phone. New ones can be made from the setup page, which replaces the old ones.

A model that keeps them itself, with `CanManageTwoFactorRecoveryCodes` (see [User columns](#user-columns)), has each one used up under a cache lock, so two requests can't both use it: the cache store of `guardian.cache_store` (the default one without it) must support atomic locks, shared by every server (redis, database...).

## Trusted devices

With `rememberOnDevice`, the challenge offers to trust the browser: it isn't asked for a code again for 30 days (`rememberForDays`):

```php
TwoFactorPlugin::make(rememberOnDevice: true, rememberForDays: 14)
```

They are kept in the `two_factor_trusted_devices` table (`guardian-two-factor.table`), and listed on the setup page, where users revoke one or all of them. From the code:

```php
TwoFactorPlugin::get()->listTrustedTwoFactorDevices($user);
TwoFactorPlugin::get()->revokeTrustedTwoFactorDevice($user, $deviceId);
TwoFactorPlugin::get()->revokeAllTrustedTwoFactorDevices($user);
```

Changing or resetting the password, turning two-factor off and [signing a user out everywhere](https://github.com/datalogix/laravel-guardian/blob/main/docs/users.md#signing-a-user-out-everywhere) revoke them, in every fortress. `guardian:prune` deletes the expired ones and, after `guardian-two-factor.prune.trusted_devices_days` (`GUARDIAN_PRUNE_TRUSTED_DEVICES_DAYS`, 30 by default), the revoked ones; `--days=trusted-devices=N` overrides it once. They go with the user when it is deleted, and in its data export.

## Required two-factor

Make users set up two-factor authentication on signing in, or only some of them with `requireWhen`. It gets the user, the fortress and whether the user has two-factor on: `false` when deciding whether to require the setup on signing in, `true` when deciding whether they may turn it off. The policy only adds a requirement: a user who turned two-factor on is always challenged, whatever it returns. `gracePeriodDays` lets new accounts sign in without it for that many days after they are created:

```php
TwoFactorPlugin::make(requireSetupOnLogin: true, gracePeriodDays: 7)
TwoFactorPlugin::make(requireWhen: fn ($user, $fortress, bool $isEnabled) => $user->is_admin)
```

Users it is required for can't turn it off.

A session that didn't sign in since it became required, like one a "remember me" cookie signed back in, is sent to the setup by the signed-in pages of the fortress and its `authenticatedRoutes()`. Add `TwoFactorPlugin::get()->getTwoFactorSetupMiddleware()` to your own authenticated routes (`null` without the setup page).

## Security events

These [account events](https://github.com/datalogix/laravel-guardian/blob/main/docs/users.md#account-events) change the security of the account, so a plugin sending security events tells the user of them, like by e-mail:

- two-factor authentication is enabled or disabled (`two_factor_enabled`, `two_factor_disabled`), or new recovery codes are generated (`recovery_codes_regenerated`);
- a recovery code is used to sign in (`recovery_code_used`): it says how many are left, and links to new ones when 2 or fewer are;
- the two-factor verification fails 5 times within an hour, after the right password (`two_factor_failures`).

`failuresAlert` changes how many failures record `two_factor_failures`, or `false` for none:

```php
Fortress::make()->product()->plugin(TwoFactorPlugin::make(failuresAlert: 10));
```

They are `TwoFactorAccountEvent` cases, recorded once each through `AccountEventRecorded` and telling themselves (`isSecurityEvent()`, `label()`, `lines()`, `action()`): turn one off where they are sent, by its case or its value. The failed verifications and the trusted devices revoked are recorded too, but are not security events. Each is kept in the account activity when the activity plugin is installed, but `two_factor_failures`, only when asked for, as each failed verification already is.

## Events

Each has the `fortress` and the `user`:

| Event | |
| --- | --- |
| `TwoFactorEnabled`, `TwoFactorDisabled` | Turned on or off |
| `TwoFactorChallengeSucceeded` | A code passed the challenge, with `usedRecoveryCode` |
| `TwoFactorChallengeFailed` | With the `reason`: `invalid-code`, `rate-limited` or `not-pending` (`user` may be `null`) |
| `TwoFactorRecoveryCodeUsed` | A recovery code passed the challenge |
| `TwoFactorRecoveryCodesRegenerated` | New recovery codes, with their `count` |
| `TwoFactorTrustedDeviceRemembered` | A browser was trusted, with its `deviceId` |
| `TwoFactorTrustedDeviceRevoked` | One was revoked, with its `deviceId` |
| `TwoFactorTrustedDevicesRevokedAll` | All of them were, with their `count` |

## Pages

| Key | Livewire component | Inertia page |
| --- | --- | --- |
| `two-factor-setup` | `TwoFactorSetup` | `Guardian/TwoFactorSetup` |
| `two-factor-challenge` | `TwoFactorChallenge` | `Guardian/TwoFactorChallenge` |

Their routes, layouts and responses are options of `make()`, prefixed by the page: `challengeRouteAction`, `challengeRouteSlug`, `challengeRouteName`, `challengeResponse`, `challengeLayout`, and the same with `setup`. A setup page without the challenge page throws a `TwoFactorConfigurationException` when the fortresses are validated.

The plugin publishes with the tags of Guardian, so publishing those of Guardian brings its files too: `guardian-views` (Livewire views), `guardian-inertia-vue` and `guardian-inertia-react` (Inertia pages) and `guardian-migrations`. Its config and translations have tags of their own:

```bash
php artisan vendor:publish --tag=guardian-two-factor-config
php artisan vendor:publish --tag=guardian-two-factor-lang
```

The translations go to `lang/vendor/guardian-two-factor`, like those of Guardian to `lang/vendor/guardian`. It ships a Brazilian Portuguese one.

## User columns

The migration adds three columns to the users table (`guardian-two-factor.columns`):

- `two_factor_secret`: the secret, encrypted;
- `two_factor_recovery_codes`: the recovery codes, hashed;
- `two_factor_confirmed_at`: when it was turned on.

Add the first two to the `$hidden` of your user models. Laravel Fortify uses the same names with another format: if you use it, choose others. Every fortress of the same users shares them, but only a fortress with the plugin asks for the code: a user who turned it on in one is signed in to another without it with the password alone.

To keep them elsewhere, implement the contracts on the model. A model with both contracts of the secret, or both of the recovery codes, doesn't get that column:

| Contract | |
| --- | --- |
| `TwoFactorAuthenticatable` | `hasTwoFactorEnabled($fortress)` and `getTwoFactorSecret($fortress)` |
| `CanManageTwoFactorAuthentication` | `saveTwoFactorSecret($fortress, $secret)`, with `null` to turn it off |
| `TwoFactorRecoveryCodeAuthenticatable` | `getTwoFactorRecoveryCodes($fortress)`, hashed |
| `CanManageTwoFactorRecoveryCodes` | `saveTwoFactorRecoveryCodes($fortress, $codes)`, hashed |

They get the secret with its method in front (`totp:...`) and not encrypted: encrypt it yourself.

## Testing

```bash
composer test
```

During development, the core is installed from `../laravel-guardian` through a path repository.

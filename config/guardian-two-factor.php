<?php

return [

    /**
     * 📋 Tables.
     *
     * The tables of the plugin, on the `guardian.database_connection`: `trusted_devices` keeps the browsers
     * that skip the code. Don't rename them after migrating: the rollback reads these names.
     */
    'tables' => [
        'trusted_devices' => 'guardian_two_factor_trusted_devices',
    ],

    /**
     * 📱 Authenticator Issuer.
     *
     * The name authenticator apps show next to the account (`null` uses `app.name`).
     * Only affects the codes set up after it changes.
     */
    'totp_issuer' => env('GUARDIAN_TOTP_ISSUER'),

    /**
     * 📱 Phone Country Code.
     *
     * The country calling code, like `55`, of the numbers typed without `+`, for the fortresses without
     * `phoneCountryCode`. `null` refuses them. laravel-guardian-br sets `55` when nothing else is set.
     */
    'phone_country_code' => env('GUARDIAN_TWO_FACTOR_PHONE_COUNTRY_CODE'),

    /**
     * 🔐 User Columns.
     *
     * The encrypted secret, the hashed recovery codes, when two-factor was confirmed, and the number SMS codes
     * go to, confirmed on setting it up. Add the secret and
     * recovery codes to the `$hidden` of your user models. Laravel Fortify uses the same names with another
     * format: if you use it, choose others. Don't rename them after migrating: the rollback reads these names.
     */
    'columns' => [
        'secret' => 'two_factor_secret',
        'recovery_codes' => 'two_factor_recovery_codes',
        'confirmed_at' => 'two_factor_confirmed_at',
        'phone' => 'two_factor_phone',
    ],

    /**
     * 🧹 Pruning.
     *
     * `guardian:prune` deletes expired trusted devices, and revoked ones older than `trusted_devices_days`.
     */
    'prune' => [
        'trusted_devices_days' => (int) env('GUARDIAN_PRUNE_TRUSTED_DEVICES_DAYS', 30),
    ],

];

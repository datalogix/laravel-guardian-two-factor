<?php

return [

    /**
     * 📋 Trusted Devices Table.
     *
     * Where the browsers that skip the code are kept, on the `guardian.database_connection`.
     * Don't rename it after migrating: the rollback reads this name.
     */
    'table' => 'two_factor_trusted_devices',

    /**
     * 📱 Authenticator Issuer.
     *
     * The name authenticator apps show next to the account (`null` uses `app.name`).
     * Only affects the codes set up after it changes.
     */
    'totp_issuer' => env('GUARDIAN_TOTP_ISSUER'),

    /**
     * 🔐 User Columns.
     *
     * The encrypted secret, the hashed recovery codes and when two-factor was confirmed. Add the secret and
     * recovery codes to the `$hidden` of your user models. Laravel Fortify uses the same names with another
     * format: if you use it, choose others. Don't rename them after migrating: the rollback reads these names.
     */
    'columns' => [
        'secret' => 'two_factor_secret',
        'recovery_codes' => 'two_factor_recovery_codes',
        'confirmed_at' => 'two_factor_confirmed_at',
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

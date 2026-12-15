# Laravel Guardian Two-Factor

> Two-factor authentication for [Laravel Guardian](https://github.com/datalogix/laravel-guardian): authenticator app, e-mail or SMS codes, recovery codes and trusted devices.

```bash
composer require datalogix/laravel-guardian-two-factor
```

Installation, options and pages: **[docs](https://github.com/datalogix/laravel-guardian/blob/main/docs/plugins/two-factor.md)**

## Testing

```bash
composer test     # Pest
XDEBUG_MODE=coverage vendor/bin/pest --coverage --min=100   # the coverage CI requires
composer lint     # Pint (--test --blade, which needs npm install first), PHPStan and Rector (--dry-run)
composer format   # applies Rector and Pint
npm run lint      # ESLint and Prettier (checking) on the Inertia pages; npm run format fixes
npm run typecheck # vue-tsc and tsc on the Inertia pages, against the components of the core in vendor/
```

During development, the core and `laravel-guardian-devices` are installed from `../laravel-guardian` and `../laravel-guardian-devices` through path repositories; without those directories, as in CI, they come from Packagist.

The npm scripts need Node ^22.22.2, ^24.15.0 or 26+ (`engines.node`).

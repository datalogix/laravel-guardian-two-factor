<?php

namespace Datalogix\GuardianTwoFactor\Support\TwoFactor;

use Datalogix\Guardian\Fortress;
use Datalogix\GuardianTwoFactor\Contracts\CanManageTwoFactorAuthentication;
use Datalogix\GuardianTwoFactor\Contracts\CanManageTwoFactorRecoveryCodes;
use Datalogix\GuardianTwoFactor\Contracts\TwoFactorAuthenticatable;
use Datalogix\GuardianTwoFactor\Contracts\TwoFactorRecoveryCodeAuthenticatable;
use Datalogix\GuardianTwoFactor\Enums\TwoFactorMethod;
use Datalogix\GuardianTwoFactor\Exceptions\TwoFactorSecretDecryptionException;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Cache\LockProvider;
use Illuminate\Contracts\Cache\LockTimeoutException;
use Illuminate\Contracts\Cache\Repository;
use Illuminate\Contracts\Encryption\DecryptException;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Crypt;
use Illuminate\Support\Facades\Schema;

class TwoFactorUser
{
    /**
     * Only the columns found: a worker that started before the migration ran must look again,
     * or two-factor would stay off for it. Those missing are cached by the scoped instance.
     *
     * @var array<string, true>
     */
    protected static array $columnCache = [];

    /** @var array<string, true> */
    protected array $missingColumnCache = [];

    /** @var array<string, array{method: TwoFactorMethod, secret: ?string}> */
    protected array $resolvedSecretCache = [];

    /** @var array<string, array<mixed>> */
    protected array $rawRecoveryCodesCache = [];

    protected string $recoveryCodeHashPrefix = 'sha256:';

    protected string $secretMethodSeparator = ':';

    public function hasTwoFactorEnabled(mixed $user, Fortress $fortress): bool
    {
        if ($user instanceof TwoFactorAuthenticatable) {
            return $user->hasTwoFactorEnabled($fortress);
        }

        $secret = $this->getTwoFactorSecret($user, $fortress);

        if (blank($secret)) {
            return false;
        }

        if (! $user instanceof Model || ! $this->hasConfirmedAtColumn($user)) {
            return true;
        }

        return $this->getTwoFactorConfirmedAt($user) instanceof Carbon;
    }

    public function getTwoFactorConfirmedAt(mixed $user): ?Carbon
    {
        if (! $user instanceof Model || ! $this->hasConfirmedAtColumn($user)) {
            return null;
        }

        $value = $user->getAttribute($this->getConfirmedAtColumn());

        if ($value instanceof Carbon) {
            return $value;
        }

        if (is_string($value) && filled($value)) {
            return Carbon::parse($value);
        }

        return null;
    }

    public function getTwoFactorSecret(mixed $user, Fortress $fortress): ?string
    {
        return $this->resolveStoredSecret($user, $fortress)['secret'];
    }

    public function getTwoFactorMethod(mixed $user, Fortress $fortress): TwoFactorMethod
    {
        return $this->resolveStoredSecret($user, $fortress)['method'];
    }

    /**
     * @return array{method: TwoFactorMethod, secret: ?string}
     */
    protected function resolveStoredSecret(mixed $user, Fortress $fortress): array
    {
        if (! is_object($user)) {
            return $this->buildStoredSecretParts($this->getStoredTwoFactorSecret($user, $fortress));
        }

        $cacheKey = $this->secretCacheKey($user, $fortress);

        return $this->resolvedSecretCache[$cacheKey] ??= $this->buildStoredSecretParts(
            $this->getStoredTwoFactorSecret($user, $fortress)
        );
    }

    protected function secretCacheKey(object $user, Fortress $fortress): string
    {
        if ($user instanceof Model) {
            return $user::class.'|'.$user->getKey().'|'.$fortress->getId();
        }

        return spl_object_id($user).'|'.$fortress->getId();
    }

    /**
     * @return array{method: TwoFactorMethod, secret: ?string}
     */
    protected function buildStoredSecretParts(?string $stored): array
    {
        if (! is_string($stored) || blank($stored)) {
            return ['method' => TwoFactorMethod::Totp, 'secret' => null];
        }

        return $this->parseStoredSecret($stored);
    }

    protected function getStoredTwoFactorSecret(mixed $user, Fortress $fortress): ?string
    {
        if ($user instanceof TwoFactorAuthenticatable) {
            return $user->getTwoFactorSecret($fortress);
        }

        if (! $user instanceof Model || ! $this->hasSecretColumn($user)) {
            return null;
        }

        $value = $user->getAttribute($this->getSecretColumn());

        if (! is_string($value) || blank($value)) {
            return null;
        }

        return $this->decryptSecret($value);
    }

    protected function decryptSecret(string $value): ?string
    {
        try {
            return Crypt::decryptString($value);
        } catch (DecryptException $exception) {
            report($exception);

            throw new TwoFactorSecretDecryptionException(
                'Unable to decrypt the stored two-factor secret.', previous: $exception,
            );
        }
    }

    /**
     * @return array{method: TwoFactorMethod, secret: string}
     */
    protected function parseStoredSecret(string $stored): array
    {
        $parts = explode($this->secretMethodSeparator, $stored, 2);

        if (count($parts) === 2) {
            [$method, $secret] = $parts;
            $resolvedMethod = TwoFactorMethod::tryFrom($method);

            if ($resolvedMethod instanceof TwoFactorMethod && filled($secret)) {
                return ['method' => $resolvedMethod, 'secret' => $secret];
            }
        }

        return ['method' => TwoFactorMethod::Totp, 'secret' => $stored];
    }

    public function canStoreTwoFactorSecret(mixed $user): bool
    {
        return $this->canUseContractOrColumn($user, CanManageTwoFactorAuthentication::class, $this->getSecretColumn());
    }

    public function saveTwoFactorSecret(mixed $user, Fortress $fortress, ?string $secret): bool
    {
        if ($user instanceof CanManageTwoFactorAuthentication) {
            $user->saveTwoFactorSecret($fortress, $secret);

            $this->saveTwoFactorConfirmedAt($user, $secret !== null ? now() : null);

            $this->forgetResolvedSecretCache($user, $fortress);

            return true;
        }

        if (! $user instanceof Model || ! $this->hasSecretColumn($user)) {
            return false;
        }

        $attributes = [$this->getSecretColumn() => $secret !== null ? Crypt::encryptString($secret) : null];

        if ($this->hasConfirmedAtColumn($user)) {
            $attributes[$this->getConfirmedAtColumn()] = $secret !== null ? now() : null;
        }

        $user->forceFill($attributes)->save();

        $this->forgetResolvedSecretCache($user, $fortress);

        return true;
    }

    protected function forgetResolvedSecretCache(object $user, Fortress $fortress): void
    {
        unset($this->resolvedSecretCache[$this->secretCacheKey($user, $fortress)]);
    }

    public function saveTwoFactorConfirmedAt(mixed $user, Carbon|string|int|null $confirmedAt): bool
    {
        if (! $user instanceof Model || ! $this->hasConfirmedAtColumn($user)) {
            return false;
        }

        $user->forceFill([$this->getConfirmedAtColumn() => $confirmedAt])->save();

        return true;
    }

    public function canStoreTwoFactorRecoveryCodes(mixed $user): bool
    {
        return $this->canUseContractOrColumn($user, CanManageTwoFactorRecoveryCodes::class, $this->getRecoveryCodesColumn());
    }

    /**
     * @param  array<string>  $codes
     */
    public function saveTwoFactorRecoveryCodes(mixed $user, Fortress $fortress, array $codes): bool
    {
        return $this->persistTwoFactorRecoveryCodes($user, $fortress, $codes);
    }

    public function getTwoFactorRecoveryCodesCount(mixed $user, Fortress $fortress): int
    {
        return count($this->getStoredTwoFactorRecoveryCodes($user, $fortress));
    }

    public function consumeTwoFactorRecoveryCode(mixed $user, Fortress $fortress, string $candidate): bool
    {
        if (! $this->canStoreTwoFactorRecoveryCodes($user)) {
            return false;
        }

        $normalizedCandidate = $this->normalizeRecoveryCode($candidate);

        if (blank($normalizedCandidate)) {
            return false;
        }

        if (
            $user instanceof Model
            && ! $user instanceof CanManageTwoFactorRecoveryCodes
            && $this->hasRecoveryCodesColumn($user)
        ) {
            return $this->consumeStoredRecoveryCodeWithLock($user, $fortress, $normalizedCandidate);
        }

        return $this->consumeContractRecoveryCodeWithLock($user, $fortress, $normalizedCandidate);
    }

    /**
     * The contract keeps the codes where no row can be locked: two requests must still not both use one code.
     */
    protected function consumeContractRecoveryCodeWithLock(mixed $user, Fortress $fortress, string $normalizedCandidate): bool
    {
        $consume = function () use ($user, $fortress, $normalizedCandidate): bool {
            // Read again under the lock: the model loaded before it, and the codes cached from it, may hold a code
            // another request used meanwhile.
            $current = $user instanceof Model ? $user->fresh() : $user;

            if ($current === null) {
                return false;
            }

            $this->forgetRawRecoveryCodesCache($current, $fortress);

            $remaining = $this->extractRemainingRecoveryCodes(
                $this->getStoredTwoFactorRecoveryCodes($current, $fortress),
                $normalizedCandidate,
            );

            if ($remaining === null) {
                return false;
            }

            return $this->persistTwoFactorRecoveryCodes($current, $fortress, $remaining);
        };

        if (! $user instanceof Authenticatable) {
            return $consume();
        }

        try {
            /** @var Repository&LockProvider $cache */
            $cache = Cache::store(config('guardian.cache_store'));

            return $cache->lock('guardian.'.$fortress->getId().'.2fa-recovery.'.$user::class.'.'.$user->getAuthIdentifier(), 10)->block(5, $consume);
        } catch (LockTimeoutException) {
            return false;
        }
    }

    protected function consumeStoredRecoveryCodeWithLock(Model $user, Fortress $fortress, string $normalizedCandidate): bool
    {
        // The lock only holds inside a transaction of the connection of the user.
        return $user->getConnection()->transaction(function () use ($user, $fortress, $normalizedCandidate): bool {
            $locked = $user->newQuery()->lockForUpdate()->find($user->getKey());

            if (! $locked) {
                return false;
            }

            $available = $this->filterRecoveryCodes(
                $this->decodeStoredRecoveryCodesValue($locked->getAttribute($this->getRecoveryCodesColumn()))
            );

            $remaining = $this->extractRemainingRecoveryCodes($available, $normalizedCandidate);

            if ($remaining === null) {
                return false;
            }

            $locked->forceFill([
                $this->getRecoveryCodesColumn() => json_encode($remaining),
            ])->save();

            $this->forgetRawRecoveryCodesCache($user, $fortress);

            return true;
        });
    }

    /**
     * @param  list<string>  $available
     * @return list<string>|null
     */
    protected function extractRemainingRecoveryCodes(array $available, string $normalizedCandidate): ?array
    {
        $hashedCandidate = $this->hashRecoveryCode($normalizedCandidate);
        $remaining = [];
        $consumed = false;

        foreach ($available as $code) {
            if (! $consumed && $this->isRecoveryCodeMatch($code, $hashedCandidate)) {
                $consumed = true;

                continue;
            }

            $remaining[] = $code;
        }

        return $consumed ? $remaining : null;
    }

    /**
     * @param  array<string>  $codes
     */
    protected function persistTwoFactorRecoveryCodes(mixed $user, Fortress $fortress, array $codes): bool
    {
        // Hashed wherever they are kept; the codes left after one was used are hashed already.
        $codes = array_map(
            fn (string $code): string => $this->isHashedRecoveryCode($code) ? $code : $this->hashRecoveryCode($code),
            array_values($codes),
        );

        if ($user instanceof CanManageTwoFactorRecoveryCodes) {
            $user->saveTwoFactorRecoveryCodes($fortress, $codes);

            $this->forgetRawRecoveryCodesCache($user, $fortress);

            return true;
        }

        if (! $user instanceof Model || ! $this->hasRecoveryCodesColumn($user)) {
            return false;
        }

        $user->forceFill([
            $this->getRecoveryCodesColumn() => json_encode($codes),
        ])->save();

        $this->forgetRawRecoveryCodesCache($user, $fortress);

        return true;
    }

    protected function forgetRawRecoveryCodesCache(object $user, Fortress $fortress): void
    {
        unset($this->rawRecoveryCodesCache[$this->secretCacheKey($user, $fortress)]);
    }

    protected function canUseContractOrColumn(mixed $user, string $contract, string $column): bool
    {
        return $user instanceof $contract
            || ($user instanceof Model && $this->hasColumn($user, $column));
    }

    protected function hasSecretColumn(Model $user): bool
    {
        return $this->hasColumn($user, $this->getSecretColumn());
    }

    protected function hasRecoveryCodesColumn(Model $user): bool
    {
        return $this->hasColumn($user, $this->getRecoveryCodesColumn());
    }

    protected function hasConfirmedAtColumn(Model $user): bool
    {
        return $this->hasColumn($user, $this->getConfirmedAtColumn());
    }

    protected function hasColumn(Model $user, string $column): bool
    {
        $cacheKey = $user::class.'|'.$user->getConnectionName().'|'.$user->getTable().'|'.$column;

        if (isset(self::$columnCache[$cacheKey]) || array_key_exists($column, $user->getAttributes())) {
            return true;
        }

        if (isset($this->missingColumnCache[$cacheKey])) {
            return false;
        }

        try {
            $exists = Schema::connection($user->getConnectionName())->hasColumn($user->getTable(), $column);
        } catch (\Throwable $exception) {
            report($exception);

            $exists = false;
        }

        if ($exists) {
            self::$columnCache[$cacheKey] = true;
        } else {
            $this->missingColumnCache[$cacheKey] = true;
        }

        return $exists;
    }

    /**
     * The number SMS codes go to, confirmed on setting two-factor up: none on a model without the column.
     */
    public function getTwoFactorPhone(mixed $user): ?string
    {
        if (! $user instanceof Model || ! $this->hasColumn($user, $this->getPhoneColumn())) {
            return null;
        }

        $phone = $user->getAttribute($this->getPhoneColumn());

        return is_string($phone) && filled($phone) ? $phone : null;
    }

    public function canStoreTwoFactorPhone(mixed $user): bool
    {
        return $user instanceof Model && $this->hasColumn($user, $this->getPhoneColumn());
    }

    public function saveTwoFactorPhone(mixed $user, ?string $phone): bool
    {
        if (! $user instanceof Model || ! $this->hasColumn($user, $this->getPhoneColumn())) {
            return false;
        }

        $user->forceFill([$this->getPhoneColumn() => $phone])->save();

        return true;
    }

    public function getPhoneColumn(): string
    {
        return config('guardian-two-factor.columns.phone') ?? 'two_factor_phone';
    }

    public function getSecretColumn(): string
    {
        return config('guardian-two-factor.columns.secret') ?? 'two_factor_secret';
    }

    public function getRecoveryCodesColumn(): string
    {
        return config('guardian-two-factor.columns.recovery_codes') ?? 'two_factor_recovery_codes';
    }

    public function getConfirmedAtColumn(): string
    {
        return config('guardian-two-factor.columns.confirmed_at') ?? 'two_factor_confirmed_at';
    }

    /**
     * @return list<string>
     */
    protected function getStoredTwoFactorRecoveryCodes(mixed $user, Fortress $fortress): array
    {
        return $this->filterRecoveryCodes($this->rawStoredRecoveryCodes($user, $fortress));
    }

    /**
     * @return array<mixed>
     */
    protected function rawStoredRecoveryCodes(mixed $user, Fortress $fortress): array
    {
        if (! is_object($user)) {
            return $this->resolveRawStoredRecoveryCodes($user, $fortress);
        }

        $cacheKey = $this->secretCacheKey($user, $fortress);

        return $this->rawRecoveryCodesCache[$cacheKey] ??= $this->resolveRawStoredRecoveryCodes($user, $fortress);
    }

    /**
     * @return array<mixed>
     */
    protected function resolveRawStoredRecoveryCodes(mixed $user, Fortress $fortress): array
    {
        if ($user instanceof TwoFactorRecoveryCodeAuthenticatable) {
            return $user->getTwoFactorRecoveryCodes($fortress);
        }

        if (! $user instanceof Model || ! $this->hasRecoveryCodesColumn($user)) {
            return [];
        }

        return $this->decodeStoredRecoveryCodesValue($user->getAttribute($this->getRecoveryCodesColumn()));
    }

    /**
     * @return array<mixed>
     */
    protected function decodeStoredRecoveryCodesValue(mixed $value): array
    {
        if (is_array($value)) {
            return $value;
        }

        if (is_string($value) && filled($value)) {
            $decoded = json_decode($value, true);

            if (is_array($decoded)) {
                return $decoded;
            }
        }

        return [];
    }

    /**
     * @param  array<mixed>  $codes
     * @return list<string>
     */
    protected function filterRecoveryCodes(array $codes): array
    {
        return array_values(array_filter($codes, fn ($code): bool => is_string($code) && $this->isHashedRecoveryCode($code)));
    }

    protected function normalizeRecoveryCode(string $code): string
    {
        return strtolower(preg_replace('/[^a-zA-Z0-9]/', '', $code));
    }

    protected function hashRecoveryCode(string $code): string
    {
        return $this->recoveryCodeHashPrefix.hash('sha256', $this->normalizeRecoveryCode($code));
    }

    protected function isHashedRecoveryCode(string $code): bool
    {
        return str_starts_with($code, $this->recoveryCodeHashPrefix);
    }

    protected function isRecoveryCodeMatch(string $storedCode, string $hashedCandidate): bool
    {
        return hash_equals($storedCode, $hashedCandidate);
    }
}

<?php

namespace Datalogix\GuardianTwoFactor\Support\TwoFactor;

use Carbon\CarbonInterface;
use Datalogix\Guardian\Fortress;
use Datalogix\Guardian\Support\Database\AuthenticatableType;
use Datalogix\Guardian\Support\Database\ForgetsUsers;
use Datalogix\Guardian\Support\Database\HasTable;
use Datalogix\Guardian\Support\HumanTime;
use Datalogix\Guardian\Support\Requests\DeviceName;
use Datalogix\Guardian\Support\Requests\RequestOrigin;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Query\Builder;

class TrustedDevices
{
    use ForgetsUsers, HasTable;

    public function table(): string
    {
        return config('guardian-two-factor.tables.trusted_devices') ?? 'guardian_two_factor_trusted_devices';
    }

    /**
     * @return array{id: int, token: string, expires_at: CarbonInterface}|null
     */
    public function issue(Fortress $fortress, Authenticatable $user, int $days = 30, ?string $name = null): ?array
    {
        if (! $this->isAvailable()) {
            return null;
        }

        $token = bin2hex(random_bytes(32));
        $tokenHash = hash('sha256', $token);
        $now = now();
        $expiresAt = now()->addDays(max(1, $days));

        $id = $this->query()->insertGetId([
            ...$this->userAttributes($fortress, $user),
            'name' => $name ?? DeviceName::storableFromUserAgent(RequestOrigin::userAgent()),
            'ip_address' => RequestOrigin::ip(),
            'user_agent' => RequestOrigin::userAgent(),
            'token_hash' => $tokenHash,
            'last_used_at' => $now,
            'expires_at' => $expiresAt,
            'created_at' => $now,
            'updated_at' => $now,
        ]);

        return [
            'id' => (int) $id,
            'token' => $token,
            'expires_at' => $expiresAt,
        ];
    }

    public function touchIfValid(Fortress $fortress, Authenticatable $user, int $deviceId, string $token): bool
    {
        if (! $this->isAvailable()) {
            return false;
        }

        $record = $this->scopeForUser($this->query()->where('id', $deviceId), $fortress, $user)
            ->whereNull('revoked_at')
            ->first();

        if (! $record) {
            return false;
        }

        if ($record->expires_at && now()->greaterThan($record->expires_at)) {
            $this->revoke((int) $record->id, $fortress, $user);

            return false;
        }

        if (! hash_equals((string) $record->token_hash, hash('sha256', $token))) {
            return false;
        }

        $this->query()
            ->where('id', $record->id)
            ->update([
                'last_used_at' => now(),
                'updated_at' => now(),
            ]);

        return true;
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    public function list(Fortress $fortress, Authenticatable $user): array
    {
        if (! $this->isAvailable()) {
            return [];
        }

        return $this->scopeForUser($this->query(), $fortress, $user)
            ->whereNull('revoked_at')
            ->where(function ($query): void {
                $query->whereNull('expires_at')->orWhere('expires_at', '>', now());
            })
            ->latest('last_used_at')
            ->get(['id', 'name', 'ip_address', 'user_agent', 'last_used_at', 'expires_at', 'created_at'])
            ->map(fn ($row): array => [...(array) $row, 'last_used' => app(HumanTime::class)->describe($row->last_used_at)])
            ->all();
    }

    /**
     * Those still trusted in every fortress, for the export of the data of the user.
     *
     * @return array<int, array<string, mixed>>
     */
    public function listEverywhere(Authenticatable $user): array
    {
        if (! $this->isAvailable()) {
            return [];
        }

        return $this->query()
            ->whereIn('authenticatable_type', AuthenticatableType::candidates($user))
            ->where('authenticatable_id', (string) $user->getAuthIdentifier())
            ->whereNull('revoked_at')
            ->where(fn ($query) => $query->whereNull('expires_at')->orWhere('expires_at', '>', now()))
            ->latest('last_used_at')
            ->get(['fortress_id', 'name', 'ip_address', 'user_agent', 'last_used_at', 'expires_at', 'created_at'])
            ->map(fn ($row): array => (array) $row)
            ->all();
    }

    public function revoke(int $deviceId, Fortress $fortress, Authenticatable $user): bool
    {
        if (! $this->isAvailable()) {
            return false;
        }

        return $this->scopeForUser($this->query()->where('id', $deviceId), $fortress, $user)
            ->whereNull('revoked_at')
            ->update([
                'revoked_at' => now(),
                'updated_at' => now(),
            ]) > 0;
    }

    public function revokeAll(Fortress $fortress, Authenticatable $user): int
    {
        if (! $this->isAvailable()) {
            return 0;
        }

        return $this->scopeForUser($this->query(), $fortress, $user)
            ->whereNull('revoked_at')
            ->update([
                'revoked_at' => now(),
                'updated_at' => now(),
            ]);
    }

    /**
     * In every fortress: they all trust the same password and two-factor secret.
     */
    public function revokeEverywhere(Authenticatable $user): int
    {
        if (! $this->isAvailable()) {
            return 0;
        }

        return $this->query()
            ->whereIn('authenticatable_type', AuthenticatableType::candidates($user))
            ->where('authenticatable_id', (string) $user->getAuthIdentifier())
            ->whereNull('revoked_at')
            ->update([
                'revoked_at' => now(),
                'updated_at' => now(),
            ]);
    }

    public function prune(int $retentionDays = 30): int
    {
        if (! $this->isAvailable()) {
            return 0;
        }

        $retentionDays = max(0, $retentionDays);
        $cutoff = now()->subDays($retentionDays);

        return $this->query()
            ->where(function ($query) use ($cutoff): void {
                $query->where(function ($expired): void {
                    $expired->whereNotNull('expires_at')
                        ->where('expires_at', '<=', now());
                })->orWhere(function ($revoked) use ($cutoff): void {
                    $revoked->whereNotNull('revoked_at')
                        ->where('revoked_at', '<=', $cutoff);
                });
            })
            ->delete();
    }

    protected function scopeForUser(Builder $query, Fortress $fortress, Authenticatable $user): Builder
    {
        return $query
            ->where('fortress_id', $fortress->getId())
            ->where('auth_guard', $fortress->getGuard())
            ->whereIn('authenticatable_type', AuthenticatableType::candidates($user))
            ->where('authenticatable_id', (string) $user->getAuthIdentifier());
    }

    /**
     * @return array<string, string>
     */
    protected function userAttributes(Fortress $fortress, Authenticatable $user): array
    {
        return [
            'fortress_id' => $fortress->getId(),
            'auth_guard' => $fortress->getGuard(),
            'authenticatable_type' => AuthenticatableType::of($user),
            'authenticatable_id' => (string) $user->getAuthIdentifier(),
        ];
    }
}

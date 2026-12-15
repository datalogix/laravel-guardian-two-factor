<?php

namespace Datalogix\GuardianTwoFactor\Support\TwoFactor;

use Datalogix\Guardian\Fortress;
use Datalogix\GuardianTwoFactor\Enums\TwoFactorAccountEvent;
use Datalogix\GuardianTwoFactor\Events\AllTwoFactorTrustedDevicesRevoked;
use Datalogix\GuardianTwoFactor\Events\TwoFactorTrustedDeviceRemembered;
use Datalogix\GuardianTwoFactor\Events\TwoFactorTrustedDeviceRevoked;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Facades\Cookie;

class TwoFactorTrustedDeviceManager
{
    public function __construct(
        protected TwoFactorUser $twoFactorUser,
        protected TrustedDevices $trustedDevices,
    ) {}

    public function remember(
        Fortress $fortress,
        Authenticatable $user,
        bool $enabled,
        int $days,
        string $cookieName,
    ): void {
        if (! $enabled) {
            return;
        }

        $secret = $this->twoFactorUser->getTwoFactorSecret($user, $fortress);

        if (! is_string($secret) || blank($secret)) {
            return;
        }

        $issued = $this->trustedDevices->issue($fortress, $user, $days);

        if (! is_array($issued)) {
            return;
        }

        Cookie::queue(Cookie::make(
            $cookieName,
            "{$issued['id']}|{$issued['token']}",
            $days * 1440,
            null,
            null,
            $this->resolveSecureCookieFlag(),
            true,
            false,
            // Null follows session.same_site, like the session cookie it stands next to.
            null,
        ));

        if ($user instanceof Model) {
            event(new TwoFactorTrustedDeviceRemembered($fortress, $user, (int) $issued['id']));
        }
    }

    public function forget(string $cookieName): void
    {
        Cookie::queue(Cookie::forget($cookieName));
    }

    protected function resolveSecureCookieFlag(): bool
    {
        $secure = config('session.secure');

        return is_bool($secure) ? $secure : request()->isSecure();
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    public function list(Fortress $fortress, Authenticatable $user): array
    {
        return $this->trustedDevices->list($fortress, $user);
    }

    public function revoke(Fortress $fortress, Authenticatable $user, int $deviceId): bool
    {
        $revoked = $this->trustedDevices->revoke($deviceId, $fortress, $user);

        if ($revoked && $user instanceof Model) {
            event(new TwoFactorTrustedDeviceRevoked($fortress, $user, $deviceId));
            $fortress->recordAccountEvent($user, TwoFactorAccountEvent::TwoFactorTrustedDeviceRevoked);
        }

        return $revoked;
    }

    public function revokeAll(Fortress $fortress, Authenticatable $user): int
    {
        $count = $this->trustedDevices->revokeAll($fortress, $user);

        if ($count > 0 && $user instanceof Model) {
            event(new AllTwoFactorTrustedDevicesRevoked($fortress, $user, $count));
            $fortress->recordAccountEvent($user, TwoFactorAccountEvent::AllTwoFactorTrustedDevicesRevoked, ['count' => $count]);
        }

        return $count;
    }

    public function revokeEverywhere(Fortress $fortress, Authenticatable $user): int
    {
        $count = $this->trustedDevices->revokeEverywhere($user);

        if ($count > 0 && $user instanceof Model) {
            event(new AllTwoFactorTrustedDevicesRevoked($fortress, $user, $count));
            $fortress->recordAccountEvent($user, TwoFactorAccountEvent::AllTwoFactorTrustedDevicesRevoked, ['count' => $count]);
        }

        return $count;
    }

    public function shouldSkipChallenge(
        Fortress $fortress,
        Authenticatable $user,
        bool $enabled,
        string $cookieName,
    ): bool {
        if (! $enabled) {
            return false;
        }

        $cookie = request()->cookie($cookieName);

        if (! is_string($cookie) || blank($cookie)) {
            return false;
        }

        $parts = explode('|', $cookie, 2);

        if (count($parts) !== 2) {
            $this->forget($cookieName);

            return false;
        }

        [$deviceId, $token] = $parts;

        if (! ctype_digit($deviceId) || blank($token)) {
            $this->forget($cookieName);

            return false;
        }

        // The cookie stays when refused: it may be of another user of this browser, and alone it trusts nobody.
        return $this->trustedDevices->touchIfValid($fortress, $user, (int) $deviceId, $token);
    }
}

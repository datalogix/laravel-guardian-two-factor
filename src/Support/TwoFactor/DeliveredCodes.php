<?php

namespace Datalogix\GuardianTwoFactor\Support\TwoFactor;

use Datalogix\Guardian\Support\Security\KeyedHash;
use Datalogix\Guardian\Support\Session\SessionState;
use Datalogix\GuardianTwoFactor\Support\TwoFactor\Concerns\UpdatesSessionState;
use Illuminate\Contracts\Cache\Repository;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Str;

/**
 * Codes sent by e-mail or SMS: only a keyed hash is kept, each is accepted once,
 * and a few wrong guesses discard it.
 */
class DeliveredCodes
{
    use UpdatesSessionState;

    public const MAX_WRONG_ATTEMPTS = 5;

    protected const KEY = 'delivered_code';

    public function __construct(
        protected SessionState $state,
    ) {}

    public function issue(string $sessionKey, int|false|null $ttl): ?string
    {
        $code = $this->generate();

        $session = $this->updateState($sessionKey, fn (array $session): array => [
            ...$session,
            // The id keeps the counters of each code apart: two users can get the same digits. Keyed, so the
            // session store alone does not reveal the code.
            self::KEY => ['id' => Str::random(40), 'hash' => KeyedHash::make($code), 'issued_at' => now()->timestamp],
        ], $ttl);

        return $session === null ? null : $code;
    }

    public function verify(string $sessionKey, string $code, int|false|null $ttl): bool
    {
        $delivered = $this->state->getUnexpired($sessionKey, $ttl)[self::KEY] ?? null;

        if (! is_array($delivered) || $this->hasExpired($delivered, $ttl)) {
            $this->discard($sessionKey, $ttl);

            return false;
        }

        // Counted in the cache, atomically: concurrent guesses would read the same count from the session.
        $id = $delivered['id'];
        $attemptsKey = 'guardian:two-factor:delivered-code:'.$id;
        $this->cache()->add($attemptsKey, 0, $this->attemptsTtl($ttl));
        $attempt = (int) $this->cache()->increment($attemptsKey);

        $valid = $attempt <= self::MAX_WRONG_ATTEMPTS
            && KeyedHash::check($this->normalize($code), $delivered['hash'])
            // Claimed atomically, so concurrent requests log in once.
            && $this->cache()->add('guardian:two-factor:delivered-code-used:'.$id, true, $this->attemptsTtl($ttl));

        // The count stays until it expires, for requests still holding the old session.
        if ($valid || $attempt >= self::MAX_WRONG_ATTEMPTS) {
            $this->discard($sessionKey, $ttl);
        }

        return $valid;
    }

    /**
     * Whether the input has the shape of a code this class issues, so other codes are not counted as guesses of it.
     */
    public function looksLikeCode(string $code): bool
    {
        return preg_match('/^\d{6}$/', $this->normalize($code)) === 1;
    }

    protected function generate(): string
    {
        return str_pad((string) random_int(0, 999999), 6, '0', STR_PAD_LEFT);
    }

    protected function normalize(string $code): string
    {
        return (string) preg_replace('/\s+/', '', $code);
    }

    protected function discard(string $sessionKey, int|false|null $ttl): void
    {
        $this->updateState($sessionKey, function (array $session): array {
            unset($session[self::KEY]);

            return $session;
        }, $ttl);
    }

    protected function attemptsTtl(int|false|null $ttl): int
    {
        return is_int($ttl) && $ttl > 0 ? $ttl : 86400;
    }

    /**
     * @param  array<string, mixed>  $delivered
     */
    protected function hasExpired(array $delivered, int|false|null $ttl): bool
    {
        return is_int($ttl) && $ttl > 0 && ($delivered['issued_at'] + $ttl) < now()->timestamp;
    }

    protected function cache(): Repository
    {
        return Cache::store(config('guardian.cache_store'));
    }
}

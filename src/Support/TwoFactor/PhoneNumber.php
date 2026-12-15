<?php

namespace Datalogix\GuardianTwoFactor\Support\TwoFactor;

/**
 * A phone number for SMS codes, kept in E.164: a plus and the digits, like +5511999990000.
 */
class PhoneNumber
{
    /**
     * The longest national number, by calling code, where it is fixed: a longer one starting with the code has it
     * already. Not told for the others, whose lengths vary.
     */
    protected const NATIONAL_LENGTHS = ['1' => 10, '55' => 11];

    /**
     * Typed with spaces, dashes, dots or parentheses. Without `+`, the number takes `$countryCode` (like `55`),
     * dropping the leading trunk zero, or is refused without one.
     */
    public static function normalize(?string $typed, ?string $countryCode = null): ?string
    {
        $typed = trim((string) $typed);

        if ($typed === '' || preg_match('/[^\d\s\-().+]/', $typed) === 1) {
            return null;
        }

        $digits = preg_replace('/\D/', '', $typed);

        if (preg_match('/^[\s(]*\+/', $typed) !== 1) {
            if ($countryCode === null) {
                return null;
            }

            $digits = ltrim($digits, '0');

            if (! static::hasCountryCode($digits, $countryCode)) {
                $digits = $countryCode.$digits;
            }
        }

        $number = '+'.$digits;

        return preg_match('/^\+[1-9]\d{7,14}$/', $number) === 1 ? $number : null;
    }

    /**
     * Only by the length: `55` is an area code of Brazil too.
     */
    protected static function hasCountryCode(string $digits, string $countryCode): bool
    {
        $nationalLength = static::NATIONAL_LENGTHS[$countryCode] ?? null;

        return $nationalLength !== null && str_starts_with($digits, $countryCode) && strlen($digits) > $nationalLength;
    }

    /**
     * Enough to recognize it: `•••• 0000`.
     */
    public static function mask(?string $number): ?string
    {
        return blank($number) ? null : '•••• '.substr($number, -4);
    }
}

<?php

declare(strict_types=1);

namespace SaToken\Security;

use CryptoSm\SM3\HmacSm3;
use SaToken\Exception\SaTokenException;
use SensitiveParameter;

/** RFC 6238 TOTP with a 30-second period and an explicit HMAC-SM3 extension. */
final class SaTotp
{
    /** Generate a fixed-width code from raw secret bytes, not Base32 text. */
    public static function generate(
        #[SensitiveParameter] string $secret,
        string $algorithm,
        ?int $timestamp = null,
        int $digits = 6,
    ): string {
        [$algorithm, $step] = self::parameters($secret, $algorithm, $timestamp, $digits);
        return self::code($secret, $algorithm, $step, $digits);
    }

    /**
     * Return the matching step (including 0) or null. Window 1 allows ±30 seconds.
     * The caller must atomically advance the factor's last step before granting access.
     */
    public static function verify(
        #[SensitiveParameter] string $secret,
        string $algorithm,
        #[SensitiveParameter] string $code,
        ?int $timestamp = null,
        int $lastStep = -1,
        int $window = 0,
        int $digits = 6,
    ): ?int {
        [$algorithm, $step] = self::parameters($secret, $algorithm, $timestamp, $digits);
        if ($lastStep < -1 || $window < 0 || $window > 1) {
            throw new SaTokenException('TOTP 上次使用的时间步不能小于 -1，容差窗口只能为 0 或 1');
        }
        if (strlen($code) !== $digits || preg_match('/\A[0-9]+\z/', $code) !== 1) {
            return null;
        }

        $matched = null;
        foreach ($window === 0 ? [$step] : [$step, $step - 1, $step + 1] as $candidate) {
            if ($candidate < 0) {
                continue;
            }
            // Compare every candidate even after a match.
            if (hash_equals(self::code($secret, $algorithm, $candidate, $digits), $code) && $matched === null) {
                $matched = $candidate;
            }
        }
        return $matched !== null && $matched > $lastStep ? $matched : null;
    }

    /** @return array{string, int} */
    private static function parameters(#[SensitiveParameter] string $secret, string $algorithm, ?int $timestamp, int $digits): array
    {
        $algorithm = strtolower($algorithm);
        $timestamp ??= time();
        if (!in_array($algorithm, ['sha1', 'sha256', 'sha512', 'sm3'], true)) {
            throw new SaTokenException('TOTP 仅支持 SHA1、SHA256、SHA512 和 SM3');
        }
        if (strlen($secret) < 16) {
            throw new SaTokenException('TOTP 密钥至少需要 16 字节');
        }
        if ($timestamp < 0 || ($digits !== 6 && $digits !== 8)) {
            throw new SaTokenException('TOTP 时间戳不能为负数，验证码只能为 6 或 8 位');
        }
        return [$algorithm, intdiv($timestamp, 30)];
    }

    private static function code(#[SensitiveParameter] string $secret, string $algorithm, int $step, int $digits): string
    {
        $counter = pack('N2', $step >> 32, $step);
        $mac = $algorithm === 'sm3'
            ? hex2bin(HmacSm3::hmac($secret, $counter))
            : hash_hmac($algorithm, $counter, $secret, true);
        if ($mac === false || strlen($mac) < 20) {
            throw new SaTokenException('TOTP 摘要计算失败');
        }

        $offset = ord($mac[-1]) & 0x0f;
        $word = unpack('N', $mac, $offset)[1] ?? null;
        if (!is_int($word)) {
            throw new SaTokenException('TOTP 摘要截取失败');
        }
        return str_pad((string) (($word & 0x7fffffff) % (10 ** $digits)), $digits, '0', STR_PAD_LEFT);
    }
}

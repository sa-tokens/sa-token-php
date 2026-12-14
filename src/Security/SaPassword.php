<?php

declare(strict_types=1);

namespace SaToken\Security;

use SaToken\Exception\SaTokenException;
use SensitiveParameter;

/** One-way password storage using native PBKDF2-HMAC-SM3. */
final class SaPassword
{
    private const MIN_ITERATIONS = 600_000;
    private const MAX_ITERATIONS = 1_000_000;

    /** Store the algorithm, version, work factor, random salt and derived key together. */
    public static function hash(#[SensitiveParameter] string $password, int $iterations = self::MIN_ITERATIONS): string
    {
        if (!self::validPassword($password)) {
            throw new SaTokenException('密码长度必须在 1 到 4096 字节之间，且不能包含 NUL');
        }
        if (!self::validIterations($iterations)) {
            throw new SaTokenException('PBKDF2-SM3 迭代次数必须在 600000 到 1000000 之间');
        }

        $salt = random_bytes(16);
        return '$sa-pbkdf2-sm3$v=1$i=' . $iterations . '$' . bin2hex($salt) . '$' . self::derive($password, $salt, $iterations);
    }

    /** Reject malformed hashes and unsupported formats before doing expensive work. */
    public static function verify(#[SensitiveParameter] string $password, #[SensitiveParameter] string $hash): bool
    {
        $record = self::parse($hash);
        if ($record === null || !self::validPassword($password)) {
            return false;
        }
        [$iterations, $salt, $expected] = $record;
        return hash_equals($expected, self::derive($password, $salt, $iterations));
    }

    /** Check only after successful verification. Never lower a stronger work factor. */
    public static function needsRehash(#[SensitiveParameter] string $hash, int $iterations = self::MIN_ITERATIONS): bool
    {
        if (!self::validIterations($iterations)) {
            throw new SaTokenException('PBKDF2-SM3 迭代次数必须在 600000 到 1000000 之间');
        }
        $record = self::parse($hash);
        return $record === null || $record[0] < $iterations;
    }

    private static function validPassword(#[SensitiveParameter] string $password): bool
    {
        return $password !== '' && strlen($password) <= 4096 && !str_contains($password, "\0");
    }

    private static function validIterations(int $iterations): bool
    {
        return $iterations >= self::MIN_ITERATIONS && $iterations <= self::MAX_ITERATIONS;
    }

    /** @return array{int, string, string}|null */
    private static function parse(#[SensitiveParameter] string $hash): ?array
    {
        $pattern = '/\A\$sa-pbkdf2-sm3\$v=1\$i=([1-9][0-9]{5,6})\$([0-9a-f]{32})\$([0-9a-f]{64})\z/';
        if (preg_match($pattern, $hash, $parts) !== 1) {
            return null;
        }
        $iterations = (int) $parts[1];
        $salt = hex2bin($parts[2]);
        return self::validIterations($iterations) && $salt !== false ? [$iterations, $salt, $parts[3]] : null;
    }

    private static function derive(#[SensitiveParameter] string $password, string $salt, int $iterations): string
    {
        $key = function_exists('openssl_pbkdf2') ? @openssl_pbkdf2($password, $salt, 32, $iterations, 'sm3') : false;
        if ($key === false || strlen($key) !== 32) {
            throw new SaTokenException('国密密码哈希需要支持 PBKDF2-HMAC-SM3 的 OpenSSL');
        }
        return bin2hex($key);
    }
}

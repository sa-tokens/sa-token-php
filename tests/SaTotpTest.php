<?php

declare(strict_types=1);

namespace SaToken\Tests;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use SaToken\Exception\SaTokenException;
use SaToken\Security\SaTotp;

final class SaTotpTest extends TestCase
{
    private const SECRET = '12345678901234567890';

    /** RFC 6238 Appendix B, using the 20/32/64-byte seeds in Appendix A.
     * @return iterable<string, array{string, string, int, string}>
     */
    public static function rfcVectors(): iterable
    {
        $vectors = [
            [59, '94287082', '46119246', '90693936'],
            [1111111109, '07081804', '68084774', '25091201'],
            [1111111111, '14050471', '67062674', '99943326'],
            [1234567890, '89005924', '91819424', '93441116'],
            [2000000000, '69279037', '90698825', '38618901'],
            [20000000000, '65353130', '77737706', '47863826'],
        ];
        foreach ($vectors as [$timestamp, $sha1, $sha256, $sha512]) {
            yield "SHA1 at $timestamp" => [self::SECRET, 'SHA1', $timestamp, $sha1];
            yield "SHA256 at $timestamp" => [self::SECRET . '123456789012', 'SHA256', $timestamp, $sha256];
            yield "SHA512 at $timestamp" => [str_repeat(self::SECRET, 3) . '1234', 'SHA512', $timestamp, $sha512];
        }
    }

    #[DataProvider('rfcVectors')]
    public function testRfc6238(string $secret, string $algorithm, int $timestamp, string $expected): void
    {
        self::assertSame($expected, SaTotp::generate($secret, $algorithm, $timestamp, 8));
        self::assertSame(intdiv($timestamp, 30), SaTotp::verify($secret, $algorithm, $expected, $timestamp, digits: 8));
        self::assertSame(substr($expected, -6), SaTotp::generate($secret, $algorithm, $timestamp));
    }

    public function testSm3AgainstIndependentOpenSslHmacVectors(): void
    {
        // OpenSSL dgst -sm3 -mac HMAC over the eight-byte big-endian counter.
        self::assertSame('614758', SaTotp::generate(self::SECRET, 'sm3', 59));
        self::assertSame('00363153', SaTotp::generate(self::SECRET, 'SM3', 20000000000, 8));
        self::assertSame(1, SaTotp::verify(self::SECRET, 'SM3', '614758', 59));
        self::assertSame(666666666, SaTotp::verify(self::SECRET, 'SM3', '00363153', 20000000000, digits: 8));
        self::assertSame('392665', SaTotp::generate(self::SECRET, 'SM3', 128849018880)); // Step 2^32.
        self::assertSame('754168', SaTotp::generate(implode('', array_map('chr', range(0, 31))), 'SM3', 59));
    }

    public function testWindowAndLastAcceptedStep(): void
    {
        self::assertSame(0, SaTotp::verify(self::SECRET, 'SM3', '945255', 0, window: 1));
        self::assertSame(0, SaTotp::verify(self::SECRET, 'SM3', '945255', 29));
        self::assertNull(SaTotp::verify(self::SECRET, 'SM3', '945255', 30));
        self::assertSame(0, SaTotp::verify(self::SECRET, 'SM3', '945255', 30, window: 1));
        self::assertNull(SaTotp::verify(self::SECRET, 'SM3', '945255', 30, lastStep: 0, window: 1));
        self::assertSame(2, SaTotp::verify(self::SECRET, 'SM3', '741643', 59, lastStep: 1, window: 1));
        self::assertNull(SaTotp::verify(self::SECRET, 'SM3', '614758', 59, lastStep: 1));
        self::assertNull(SaTotp::verify(self::SECRET, 'SM3', '945255', 60, window: 1));
    }

    public function testOnlyExactAsciiCodesMatch(): void
    {
        self::assertSame(1, SaTotp::verify(self::SECRET, 'sha1', '287082', 59));
        foreach (['', '28708', '0287082', "287082\n", '２８７０８２', '28708 ', '28e082', '287083'] as $invalid) {
            self::assertNull(SaTotp::verify(self::SECRET, 'SHA1', $invalid, 59));
        }
    }

    /** @return iterable<string, array{string, string, int, int, int, int}> */
    public static function invalidSettings(): iterable
    {
        yield 'short secret' => [str_repeat('x', 15), 'SHA1', 59, -1, 0, 6];
        yield 'unsupported hash' => [self::SECRET, 'MD5', 59, -1, 0, 6];
        yield 'negative timestamp' => [self::SECRET, 'SHA1', -1, -1, 0, 6];
        yield 'invalid last step' => [self::SECRET, 'SHA1', 59, -2, 0, 6];
        yield 'negative window' => [self::SECRET, 'SHA1', 59, -1, -1, 6];
        yield 'wide window' => [self::SECRET, 'SHA1', 59, -1, 2, 6];
        yield 'invalid width' => [self::SECRET, 'SHA1', 59, -1, 0, 7];
    }

    #[DataProvider('invalidSettings')]
    public function testInvalidSettingsThrow(string $secret, string $algorithm, int $timestamp, int $lastStep, int $window, int $digits): void
    {
        $this->expectException(SaTokenException::class);
        SaTotp::verify($secret, $algorithm, '287082', $timestamp, $lastStep, $window, $digits);
    }
}

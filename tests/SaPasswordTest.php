<?php

declare(strict_types=1);

namespace SaToken\Tests;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use SaToken\Exception\SaTokenException;
use SaToken\Security\SaPassword;

final class SaPasswordTest extends TestCase
{
    // Python hashlib.pbkdf2_hmac("sm3", bytes(range(1, 82)), bytes(range(16)), 600000, 32).
    private const VECTOR = '$sa-pbkdf2-sm3$v=1$i=600000$000102030405060708090a0b0c0d0e0f$'
        . 'f4c4a467b164984c31fdeea491a66557bf327280e81c90e2543b79e89c34002a';

    public function testIndependentVectorAndLongPasswordSuffix(): void
    {
        $password = implode('', array_map('chr', range(1, 81)));
        self::assertTrue(SaPassword::verify($password, self::VECTOR));
        self::assertFalse(SaPassword::verify($password . 'x', self::VECTOR));
        self::assertFalse(SaPassword::needsRehash(self::VECTOR));
        self::assertTrue(SaPassword::needsRehash(self::VECTOR, 1_000_000));
    }

    public function testNewHashesUseIndependentSaltsAndPreserveTheFullPassword(): void
    {
        $password = str_repeat('密', 1365) . '!';
        $first = SaPassword::hash($password);
        $second = SaPassword::hash($password);
        self::assertMatchesRegularExpression('/\A\$sa-pbkdf2-sm3\$v=1\$i=600000\$[a-f0-9]{32}\$[a-f0-9]{64}\z/', $first);
        self::assertNotSame(explode('$', $first)[4], explode('$', $second)[4]);
        self::assertTrue(SaPassword::verify($password, $first));
        self::assertFalse(SaPassword::verify(substr($password, 0, -1), $first));
        self::assertFalse(SaPassword::verify($password, substr($first, 0, -1) . ($first[-1] === '0' ? '1' : '0')));
    }

    public function testStrongerCostIsHonoredAndNeverDowngraded(): void
    {
        $password = bin2hex(random_bytes(32));
        $hash = SaPassword::hash($password, 1_000_000);
        self::assertStringStartsWith('$sa-pbkdf2-sm3$v=1$i=1000000$', $hash);
        self::assertTrue(SaPassword::verify($password, $hash));
        self::assertFalse(SaPassword::needsRehash($hash));
    }

    public function testRejectsMalformedOrUnboundedRecordsBeforeDeriving(): void
    {
        $bad = [
            '',
            str_replace('sm3', 'sha256', self::VECTOR),
            str_replace('v=1', 'v=2', self::VECTOR),
            str_replace('600000', '0600000', self::VECTOR),
            str_replace('600000', '599999', self::VECTOR),
            str_replace('600000', '1000001', self::VECTOR),
            str_replace('600000', str_repeat('9', 100), self::VECTOR),
            str_replace('00010203', '000102', self::VECTOR),
            str_replace('00010203', 'GG010203', self::VECTOR),
            substr(self::VECTOR, 0, -1),
            self::VECTOR . "\n",
            self::VECTOR . '$extra',
        ];
        foreach ($bad as $hash) {
            self::assertFalse(SaPassword::verify('example', $hash));
            self::assertTrue(SaPassword::needsRehash($hash));
        }
    }

    /** @return iterable<array{string, int}> */
    public static function invalidInputs(): iterable
    {
        yield ['', 600_000];
        yield ["example\0", 600_000];
        yield [str_repeat('x', 4097), 600_000];
        yield ['example', 599_999];
        yield ['example', 1_000_001];
    }

    #[DataProvider('invalidInputs')]
    public function testRejectsInvalidInputWhenHashing(string $password, int $iterations): void
    {
        if ($iterations === 600_000) {
            self::assertFalse(SaPassword::verify($password, self::VECTOR));
        }
        $this->expectException(SaTokenException::class);
        SaPassword::hash($password, $iterations);
    }

    public function testRehashTargetMustBeInRange(): void
    {
        $this->expectException(SaTokenException::class);
        SaPassword::needsRehash(self::VECTOR, 599_999);
    }
}

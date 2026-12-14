<?php

declare(strict_types=1);

namespace SaToken\Tests;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use ReflectionMethod;
use SaToken\Config\SaTokenConfig;
use SaToken\Plugin\SaTokenCrypto;
use SaToken\Plugin\SaTokenJwt;
use SaToken\Plugin\SaTokenSmCrypto;
use SaToken\SaToken;
use SaToken\Security\SaSensitiveVerify;
use SaToken\Sign\SaSign;
use SaToken\StpLogic;
use SaToken\Util\SaTokenEncryptor;
use SensitiveParameter;

final class SaSensitiveParameterTest extends TestCase
{
    /** @return iterable<string, array{class-string, string, list<string>}> */
    public static function signatures(): iterable
    {
        yield 'OTP' => [SaSensitiveVerify::class, 'verifyCode', ['code', 'tokenBinding']];
        yield 'OTP facade' => [StpLogic::class, 'verifyOtpCode', ['code']];
        yield 'safe token' => [SaSensitiveVerify::class, 'verifySafeToken', ['token', 'tokenBinding']];
        yield 'safe token facade' => [StpLogic::class, 'checkSensitiveVerify', ['token']];
        yield 'password' => [SaTokenCrypto::class, 'bcryptVerify', ['data', 'hash']];
        yield 'AES' => [SaTokenCrypto::class, 'aesEncrypt', ['data', 'key']];
        yield 'SM4' => [SaTokenSmCrypto::class, 'sm4Encrypt', ['data', 'key']];
        yield 'RSA' => [SaTokenCrypto::class, 'rsaSign', ['privateKey']];
        yield 'runtime config' => [SaToken::class, 'init', ['config']];
        yield 'config hydration' => [SaTokenConfig::class, 'initFromArray', ['config']];
        yield 'JWT secret' => [SaTokenJwt::class, '__construct', ['config']];
        yield 'JWT bearer' => [SaTokenJwt::class, 'parseToken', ['token']];
        yield 'signature secret' => [SaSign::class, '__construct', ['config']];
        yield 'signature input' => [SaSign::class, 'verifySign', ['params']];
        yield 'storage key' => [SaTokenEncryptor::class, '__construct', ['key']];
    }

    /**
     * @param class-string $class
     * @param list<string> $names
     */
    #[DataProvider('signatures')]
    public function testCredentialParametersAreRedacted(string $class, string $method, array $names): void
    {
        $redacted = [];
        foreach ((new ReflectionMethod($class, $method))->getParameters() as $parameter) {
            if ($parameter->getAttributes(SensitiveParameter::class) !== []) {
                $redacted[] = $parameter->getName();
            }
        }
        foreach ($names as $name) {
            self::assertContains($name, $redacted);
        }
    }
}

<?php

declare(strict_types=1);

namespace SaToken\Tests;

use PHPUnit\Framework\TestCase;
use ReflectionParameter;
use SaToken\Auth\SaApiKey;
use SaToken\Auth\SaHttpAuth;
use SaToken\OAuth2\SaOAuth2Handle;
use SaToken\OAuth2\SaOAuth2Manager;
use SaToken\OAuth2\Strategy\PasswordStrategy;
use SaToken\Rpc\SaRpcContext;
use SaToken\Sso\SaSsoHandle;
use SaToken\Sso\SaSsoTemplate;
use SensitiveParameter;

final class SaAuthenticationParameterTest extends TestCase
{
    public function testAuthenticationArgumentsAreRedactedInPhpTraces(): void
    {
        foreach ([
            [SaApiKey::class, 'registerKey', 'apiSecret'],
            [SaHttpAuth::class, 'parseDigestHeader', 'header'],
            [SaOAuth2Manager::class, 'tokenByPassword', 'password'],
            [SaOAuth2Handle::class, 'exchangeTokenByCode', 'codeVerifier'],
            [SaOAuth2Handle::class, 'refreshToken', 'refreshToken'],
            [PasswordStrategy::class, 'execute', 'params'],
            [SaRpcContext::class, 'attachToHeaders', 'headers'],
            [SaSsoHandle::class, 'doLoginCallback', 'ticket'],
            [SaSsoTemplate::class, 'signParams', 'clientSecret'],
            [SaSsoTemplate::class, 'post', 'data'],
        ] as [$class, $method, $name]) {
            $parameter = new ReflectionParameter([$class, $method], $name);
            self::assertNotEmpty($parameter->getAttributes(SensitiveParameter::class), "{$class}::{$method} {$name}");
        }
    }
}

<?php

declare(strict_types=1);

namespace SaToken\OAuth2;

use SaToken\OAuth2\Data\SaOAuth2AccessToken;
use SaToken\OAuth2\Data\SaOAuth2AuthorizationCode;
use SaToken\OAuth2\Data\SaOAuth2Client;
use SaToken\OAuth2\Data\SaOAuth2IdToken;
use SaToken\SaToken;
use SensitiveParameter;

class SaOAuth2Manager
{
    protected SaOAuth2Config $config;
    protected SaOAuth2Handle $handle;

    /**
     * @param SaOAuth2Config|array<string, mixed>|null $config
     */
    public function __construct(#[SensitiveParameter] SaOAuth2Config|array|null $config = null)
    {
        if ($config instanceof SaOAuth2Config) {
            $this->config = $config;
        } elseif (is_array($config)) {
            $this->config = new SaOAuth2Config($config);
        } else {
            $oauth2Config = SaToken::getConfig()->getOauth2();
            $this->config = new SaOAuth2Config($oauth2Config);
        }

        $this->handle = new SaOAuth2Handle($this->config);
    }

    public function registerClient(#[SensitiveParameter] SaOAuth2Client $client): void
    {
        $this->handle->registerClient($client);
    }

    public function generateAuthorizationCode(
        string $clientId,
        mixed $loginId,
        string $redirectUri,
        string $scope = '',
        string $codeChallenge = '',
        string $codeChallengeMethod = '',
        string $nonce = ''
    ): SaOAuth2AuthorizationCode {
        return $this->handle->generateAuthorizationCode(
            $clientId,
            $loginId,
            $redirectUri,
            $scope,
            $codeChallenge,
            $codeChallengeMethod,
            $nonce
        );
    }

    public function exchangeTokenByCode(#[SensitiveParameter] string $code, string $clientId, #[SensitiveParameter] string $clientSecret, string $redirectUri = '', #[SensitiveParameter] string $codeVerifier = ''): SaOAuth2AccessToken
    {
        return $this->handle->exchangeTokenByCode($code, $clientId, $clientSecret, $redirectUri, $codeVerifier);
    }

    public function refreshToken(#[SensitiveParameter] string $refreshToken, string $clientId, #[SensitiveParameter] string $clientSecret): SaOAuth2AccessToken
    {
        return $this->handle->refreshToken($refreshToken, $clientId, $clientSecret);
    }

    public function tokenByPassword(string $clientId, #[SensitiveParameter] string $clientSecret, string $username, #[SensitiveParameter] string $password, string $scope = ''): SaOAuth2AccessToken
    {
        return $this->handle->tokenByPassword($clientId, $clientSecret, $username, $password, $scope);
    }

    public function tokenByClientCredentials(string $clientId, #[SensitiveParameter] string $clientSecret, string $scope = ''): SaOAuth2AccessToken
    {
        return $this->handle->tokenByClientCredentials($clientId, $clientSecret, $scope);
    }

    public function validateAccessToken(#[SensitiveParameter] string $accessToken): ?SaOAuth2AccessToken
    {
        return $this->handle->validateAccessToken($accessToken);
    }

    public function revokeAccessToken(#[SensitiveParameter] string $accessToken): void
    {
        $this->handle->revokeAccessToken($accessToken);
    }

    public function getConfig(): SaOAuth2Config
    {
        return $this->config;
    }

    public function getHandle(): SaOAuth2Handle
    {
        return $this->handle;
    }

    public function generateIdToken(string $clientId, mixed $loginId, string $scope = ''): SaOAuth2IdToken
    {
        return $this->handle->generateIdToken($clientId, $loginId, $scope);
    }
}

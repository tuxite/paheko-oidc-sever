<?php
/**
 * Authorization Server factory.
 *
 * Responsibilities:
 * - Configure OAuth2 grants
 * - Bind repositories
 * - Attach OpenID Connect ID Token response
 *
 * This factory is stateless and safe to call per request.
 */
namespace OIDC;

use League\OAuth2\Server\AuthorizationServer;
use League\OAuth2\Server\Grant\AuthCodeGrant;
use League\OAuth2\Server\Grant\RefreshTokenGrant;
use League\OAuth2\Server\CryptKey;

use OIDC\Config;
use OIDC\Repository\ClientRepository;
use OIDC\Repository\AccessTokenRepository;
use OIDC\Repository\ScopeRepository;
use OIDC\Repository\AuthCodeRepository;
use OIDC\Repository\RefreshTokenRepository;
use OIDC\Security\Keys;
use OpenIDConnectServer\IdTokenResponse;
use OpenIDConnectServer\ClaimExtractor;
use OIDC\Repository\IdentityRepository;
use OIDC\Claim\ProfileClaimSet;
use OIDC\Claim\EmailClaimSet;

final class AuthorizationServerFactory
{
    public static function create(): AuthorizationServer
    {
        // OAuth core
        $clientRepository  = new ClientRepository();
        $scopeRepository   = new ScopeRepository();

        // Tokens
        $accessTokenRepository  = new AccessTokenRepository();
        $authCodeRepository     = new AuthCodeRepository();
        $refreshTokenRepository = new RefreshTokenRepository();

        $privateKey = new CryptKey(
            keyPath: Keys::privateKeyPath(),
            passPhrase: null,
            keyPermissionsCheck: false // Permission check disabled for shared hosting environments
        );

        $encryptionKey = Keys::encryptionKey();

        $responseType = new IdTokenResponse(
            identityProvider: new IdentityRepository(),
            claimExtractor: new ClaimExtractor(),
            keyIdentifier: Keys::kid());


        $server = new AuthorizationServer(
            $clientRepository,
            $accessTokenRepository,
            $scopeRepository,
            $privateKey,
            $encryptionKey,
            $responseType
        );

        // 🔐 Authorization Code + PKCE
        $authCodeGrant = new AuthCodeGrant(
            $authCodeRepository,
            $refreshTokenRepository,
            new \DateInterval(Config::get('AUTH_CODE_TTL'))
        );

        $server->enableGrantType(
            $authCodeGrant,
            new \DateInterval(Config::get('ACCESS_TOKEN_TTL'))
        );

        // 🔁 Refresh Token
        $refreshGrant = new RefreshTokenGrant($refreshTokenRepository);
        $refreshGrant->setRefreshTokenTTL(new \DateInterval(Config::get('REFRESH_TTL')));

        $server->enableGrantType(
            $refreshGrant,
            new \DateInterval(Config::get('ACCESS_TOKEN_TTL'))
        );

        return $server;
    }
}

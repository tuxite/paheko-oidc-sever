<?php
/**
 * Resource Server factory.
 *
 * Responsibilities:
 * - Validate access tokens
 * - Verify token signature using the public key
 *
 * This server is used by protected endpoints (e.g. /userinfo).
 */
namespace OIDC;

use League\OAuth2\Server\ResourceServer;
use League\OAuth2\Server\CryptKey;

use OIDC\Repository\AccessTokenRepository;
use OIDC\Security\Keys;

final class ResourceServerFactory
{
    public static function create(): ResourceServer
    {
        $accessTokenRepository = new AccessTokenRepository();

        $publicKey = new CryptKey(
            keyPath: Keys::publicKeyPath(),
            passPhrase: null,
            keyPermissionsCheck: false // Permission check disabled to support shared hosting environments
        );

        return new ResourceServer(
            $accessTokenRepository,
            $publicKey
        );
    }
}

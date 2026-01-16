<?php

namespace OIDC\Repository;

use League\OAuth2\Server\Repositories\AccessTokenRepositoryInterface;
use League\OAuth2\Server\Entities\AccessTokenEntityInterface;
use League\OAuth2\Server\Entities\ClientEntityInterface;

use OIDC\Entity\AccessTokenEntity;
use OIDC\Database\ServerDatabase;

use OIDC\Security\Logger;

final class AccessTokenRepository implements AccessTokenRepositoryInterface
{
    public function getNewToken(
        ClientEntityInterface $clientEntity,
        array $scopes,
        ?string $userIdentifier = null
    ): AccessTokenEntityInterface {
        $accessToken = new AccessTokenEntity();

        $accessToken->setClient($clientEntity);

        // scopes must be instances of ScopeEntityInterface
        foreach ($scopes as $scope) {
            $accessToken->addScope($scope);
        }

        if ($userIdentifier !== null) {
            $accessToken->setUserIdentifier((string) $userIdentifier);
        }

        return $accessToken;
    }

    public function persistNewAccessToken(AccessTokenEntityInterface $token): void
    {
        ServerDatabase::get()->prepare(
            'INSERT INTO access_tokens (id, user_id, client_id, scopes, expires_at)
             VALUES (?, ?, ?, ?, ?)'
        )->execute([
            $token->getIdentifier(),
            (int) $token->getUserIdentifier(),
            $token->getClient()->getIdentifier(),
            json_encode(
                array_map(fn($s) => $s->getIdentifier(), $token->getScopes()),
                JSON_THROW_ON_ERROR
            ),
            $token->getExpiryDateTime()->getTimestamp(),
        ]);

        Logger::get()->info('Access token issued', [
            'token_id'  => $token->getIdentifier(),
            'client_id' => $token->getClient()->getIdentifier(),
            'user_id'   => $token->getUserIdentifier() ?? 'anonymous',
        ]);
    }

    public function revokeAccessToken(string $tokenId): void
    {
        ServerDatabase::get()->prepare(
            'DELETE FROM access_tokens WHERE id = ?'
        )->execute([$tokenId]);

        Logger::get()->info('Access token revoked', ['token_id' => $tokenId]);
    }

    public function isAccessTokenRevoked(string $tokenId): bool
    {
        $stmt = ServerDatabase::get()->prepare(
            'SELECT 1 FROM access_tokens WHERE id = ?'
        );
        $stmt->execute([$tokenId]);

        $revoked = $stmt->fetchColumn() === false;

        Logger::get()->debug('Checked if access token is revoked', [
            'token_id' => $tokenId,
            'revoked'  => $revoked,
        ]);

        return $revoked;
    }
}

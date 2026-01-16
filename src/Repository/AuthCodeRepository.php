<?php

namespace OIDC\Repository;

use League\OAuth2\Server\Repositories\AuthCodeRepositoryInterface;
use League\OAuth2\Server\Entities\AuthCodeEntityInterface;
use OIDC\Entity\AuthCodeEntity;
use OIDC\Entity\ScopeEntity;
use OIDC\Database\ServerDatabase;

use OIDC\Security\Logger;

final class AuthCodeRepository implements AuthCodeRepositoryInterface
{
    /**
     * Generate a new AuthCode entity.
     */
    public function getNewAuthCode(): AuthCodeEntityInterface
    {
        $authCode = new AuthCodeEntity();
        $authCode->setIdentifier(bin2hex(random_bytes(32))); // 🔑 unique
        return $authCode;
    }

    /**
     * Persist a new AuthCode in DB.
     */
    public function persistNewAuthCode(AuthCodeEntityInterface $code): void
    {
        $stmt = ServerDatabase::get()->prepare(
            'INSERT INTO auth_codes
            (id, user_id, client_id, scopes, expires_at, code_challenge, code_challenge_method, redirect_uri)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)'
        );

        $stmt->execute([
            $code->getIdentifier(),
            (int)$code->getUserIdentifier(),
            $code->getClient()->getIdentifier(),
            json_encode(array_map(fn($s) => $s->getIdentifier(), $code->getScopes()), JSON_THROW_ON_ERROR),
            $code->getExpiryDateTime()->getTimestamp(),
            $code->getCodeChallenge(),
            $code->getCodeChallengeMethod(),
            $code->getRedirectUri(),
        ]);

        Logger::get()->info('Auth code issued', [
            'auth_code' => $code->getIdentifier(),
            'client_id' => $code->getClient()->getIdentifier(),
            'user_id'   => $code->getUserIdentifier() ?? 'anonymous',
        ]);
    }

    /**
     * Revoke an AuthCode by its ID.
     */
    public function revokeAuthCode(string $codeId): void
    {
        $stmt = ServerDatabase::get()->prepare(
            'DELETE FROM auth_codes WHERE id = ?'
        );
        $stmt->execute([$codeId]);

        Logger::get()->info('Auth code revoked', ['auth_code' => $codeId]);
    }

    /**
     * Check if an AuthCode has been revoked.
     */
    public function isAuthCodeRevoked(string $codeId): bool
    {
        $stmt = ServerDatabase::get()->prepare(
            'SELECT 1 FROM auth_codes WHERE id = ?'
        );
        $stmt->execute([$codeId]);

        $revoked = $stmt->fetchColumn() === false;

        Logger::get()->debug('Checked if auth code is revoked', [
            'auth_code' => $codeId,
            'revoked'   => $revoked,
        ]);

        return $revoked;
    }

    /**
     * Fetch an AuthCode entity by ID.
     */
    public function getAuthCodeEntityByIdentifier(string $identifier): ?AuthCodeEntityInterface
    {
        $stmt = ServerDatabase::get()->prepare(
            'SELECT * FROM auth_codes WHERE id = ?'
        );
        $stmt->execute([$identifier]);
        $row = $stmt->fetch();

        if (!$row) {
            Logger::get()->warning('Auth code not found', ['auth_code' => $identifier]);
            return null;
        }

        $authCode = new AuthCodeEntity();
        $authCode->setIdentifier($row['id']);
        $authCode->setExpiryDateTime(
            (new \DateTimeImmutable())->setTimestamp((int)$row['expires_at'])
        );
        $authCode->setUserIdentifier((string)$row['user_id']);

        // Attach client entity
        $client = (new ClientRepository())->getClientEntity($row['client_id']);
        $authCode->setClient($client);

        // Attach scopes
        $scopes = json_decode($row['scopes'], true, 512, JSON_THROW_ON_ERROR);
        foreach ($scopes as $scope) {
            $authCode->addScope(new ScopeEntity($scope));
        }

        // PKCE support
        if (!empty($row['code_challenge'])) {
            $authCode->setCodeChallenge($row['code_challenge']);
            $authCode->setCodeChallengeMethod($row['code_challenge_method']);
        }

        Logger::get()->debug('Fetched auth code entity', ['auth_code' => $identifier]);

        return $authCode;
    }
}

<?php

namespace OIDC\Repository;

use League\OAuth2\Server\Repositories\RefreshTokenRepositoryInterface;
use League\OAuth2\Server\Entities\RefreshTokenEntityInterface;
use OIDC\Entity\RefreshTokenEntity;
use OIDC\Database\ServerDatabase;

use OIDC\Security\Logger;

final class RefreshTokenRepository implements RefreshTokenRepositoryInterface
{
    /**
     * Return a new RefreshToken entity.
     */
    public function getNewRefreshToken(): RefreshTokenEntityInterface
    {
        return new RefreshTokenEntity();
    }

    /**
     * Persist a refresh token in the database.
     * Each refresh token is linked to a single access token and can only be used once.
     */
    public function persistNewRefreshToken(RefreshTokenEntityInterface $token): void
    {
        try {
            ServerDatabase::get()->prepare(
                'INSERT INTO refresh_tokens (id, access_token_id, expires_at)
                 VALUES (?, ?, ?)'
            )->execute([
                $token->getIdentifier(),
                $token->getAccessToken()->getIdentifier(),
                $token->getExpiryDateTime()->getTimestamp(),
            ]);

            Logger::get()->info('Refresh token issued', [
                'refresh_token' => $token->getIdentifier(),
                'access_token'  => $token->getAccessToken()->getIdentifier(),
            ]);
        } catch (\Throwable $e) {
            Logger::get()->error('Failed to persist refresh token', [
                'refresh_token' => $token->getIdentifier(),
                'exception'     => $e,
            ]);
        }
    }

    /**
     * Revoke a refresh token.
     * Revoking a refresh token does NOT revoke the associated access token.
     */
    public function revokeRefreshToken(string $tokenId): void
    {
        try {
            ServerDatabase::get()->prepare(
                'DELETE FROM refresh_tokens WHERE id = ?'
            )->execute([$tokenId]);

            Logger::get()->info('Refresh token revoked', ['refresh_token' => $tokenId]);
        } catch (\Throwable $e) {
            Logger::get()->error('Failed to revoke refresh token', [
                'refresh_token' => $tokenId,
                'exception'     => $e,
            ]);
        }
    }

    /**
     * Check whether a refresh token has been revoked.
     */
    public function isRefreshTokenRevoked(string $tokenId): bool
    {
        try {
            $stmt = ServerDatabase::get()->prepare(
                'SELECT 1 FROM refresh_tokens WHERE id = ?'
            );
            $stmt->execute([$tokenId]);
            $revoked = $stmt->fetchColumn() === false;

            if ($revoked) {
                Logger::get()->notice('Checked revoked refresh token', ['refresh_token' => $tokenId]);
            }

            return $revoked;
        } catch (\Throwable $e) {
            Logger::get()->error('Failed to check refresh token revocation', [
                'refresh_token' => $tokenId,
                'exception'     => $e,
            ]);
            // Safe fallback: consider revoked if DB error occurs
            return true;
        }
    }
}

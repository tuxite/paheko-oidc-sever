<?php

namespace OIDC\Security;

use OIDC\Database\ServerDatabase;

final class RateLimitExceededException extends \RuntimeException
{
    public function __construct(public int $retryAfter)
    {
        parent::__construct('Too many requests');
    }
}

final class RateLimiter
{
    public static function check(
        string $key,
        int $maxAttempts = 10,
        int $windowSeconds = 300
    ): void {
        $db  = ServerDatabase::get();
        $now = time();

        $stmt = $db->prepare(
            'SELECT attempts, first_attempt
             FROM oidc_rate_limit
             WHERE key = :k'
        );
        $stmt->execute(['k' => $key]);
        $row = $stmt->fetch(\PDO::FETCH_ASSOC);

        if (!$row) {
            $db->prepare(
                'INSERT INTO oidc_rate_limit (key, attempts, first_attempt)
                 VALUES (:k, 1, :t)'
            )->execute([
                'k' => $key,
                't' => $now
            ]);
            return;
        }

        if ($now - (int)$row['first_attempt'] > $windowSeconds) {
            // Fenêtre expirée → reset
            $db->prepare(
                'UPDATE oidc_rate_limit
                 SET attempts = 1, first_attempt = :t
                 WHERE key = :k'
            )->execute([
                'k' => $key,
                't' => $now
            ]);
            return;
        }

        if ((int)$row['attempts'] >= $maxAttempts) {
            $retryAfter = $windowSeconds - ($now - (int)$row['first_attempt']);
            throw new RateLimitExceededException(max(1, $retryAfter));
        }

        $db->prepare(
            'UPDATE oidc_rate_limit
             SET attempts = attempts + 1
             WHERE key = :k'
        )->execute(['k' => $key]);
    }
}

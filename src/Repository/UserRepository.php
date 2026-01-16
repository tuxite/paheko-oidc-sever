<?php

namespace OIDC\Repository;

use League\OAuth2\Server\Entities\UserEntityInterface;
use OIDC\Config;
use OIDC\Entity\UserEntity;
use OIDC\Database\PahekoDatabase;
use OIDC\Security\RateLimiter;
use OIDC\Security\Logger;

final class UserRepository
{
    /**
     * Authenticate a user by email/password.
     */
    public static function authenticate(string $email, string $password): ?UserEntityInterface
    {
        $logger = Logger::get();
        try {
            RateLimiter::check('auth:' . md5($email));
        } catch (\Throwable $e) {
            $logger->warning('Rate limit exceeded', ['email' => $email]);
            return null;
        }

        $db = PahekoDatabase::get();
        $stmt = $db->prepare(
            'SELECT id, password FROM users WHERE email = :email'
        );
        $stmt->execute(['email' => $email]);
        $row = $stmt->fetch();

        if (!$row || !password_verify($password, $row['password'])) {
            usleep(random_int(100_000, 200_000)); // slow down brute force
            $logger->info('Failed authentication attempt', ['email' => $email]);
            return null;
        }

        $logger->info('User authenticated', ['user_id' => $row['id'], 'email' => $email]);
        return new UserEntity((string)$row['id']);
    }

    /**
     * Check if user is authorized for client / redirect / scopes.
     */
    public static function isAuthorized(
        int $userId,
        string $clientIdentifier,
        string $redirectUri,
        array $requestedScopes
    ): bool {
        $logger = Logger::get();
        $db = PahekoDatabase::get();

        $stmt = $db->prepare(
            'SELECT id FROM plugin_oidc_clients WHERE client_id = :cid AND enabled = 1'
        );
        $stmt->execute(['cid' => $clientIdentifier]);
        $clientId = $stmt->fetchColumn();

        if (!$clientId) {
            $logger->warning('Unauthorized client', ['client_id' => $clientIdentifier]);
            return false;
        }

        $stmt = $db->prepare(
            'SELECT a.search_id, a.scopes
             FROM plugin_oidc_authorizations a
             WHERE a.client_id = :cid
               AND a.redirect_uri = :ru
               AND a.enabled = 1'
        );
        $stmt->execute([
            'cid' => $clientId,
            'ru'  => $redirectUri
        ]);
        $auth = $stmt->fetch();

        if (!$auth) {
            $logger->warning('No authorization found', [
                'client_id' => $clientIdentifier,
                'redirect_uri' => $redirectUri,
                'user_id' => $userId
            ]);
            return false;
        }

        $allowedScopes = json_decode($auth['scopes'], true, 512, JSON_THROW_ON_ERROR);
        if (array_diff($requestedScopes, $allowedScopes)) {
            $logger->warning('Requested scopes not allowed', [
                'user_id' => $userId,
                'requested' => $requestedScopes,
                'allowed' => $allowedScopes
            ]);
            return false;
        }

        self::ensureFreshSearch((int)$auth['search_id']);

        $stmt = $db->prepare(
            'SELECT 1 FROM plugin_oidc_search_members
             WHERE search_id = :sid AND user_id = :uid'
        );
        $stmt->execute([
            'sid' => $auth['search_id'],
            'uid' => $userId
        ]);

        $authorized = (bool)$stmt->fetchColumn();
        if (!$authorized) {
            $logger->info('User not member of search', [
                'user_id' => $userId,
                'search_id' => $auth['search_id']
            ]);
        }
        return $authorized;
    }

    private static function getHmacSecret(): string
    {
        static $secret = null;
        if ($secret !== null) return $secret;

        $stmt = PahekoDatabase::get()->prepare(
            'SELECT config FROM plugins WHERE name = :name AND enabled = 1 LIMIT 1'
        );
        $stmt->execute(['name' => 'oidc']);
        $row = $stmt->fetch();

        if (!$row) throw new \RuntimeException('OIDC plugin not enabled in Paheko');

        $config = json_decode($row['config'], true, 512, JSON_THROW_ON_ERROR);
        $secret = $config['HMAC_SECRET'] ?? throw new \RuntimeException('OIDC HMAC secret missing');

        if (strlen($secret) < 32) throw new \RuntimeException('OIDC HMAC secret too short');

        return $secret;
    }

    private static function ensureFreshSearch(int $searchId): void
    {
        $stmt = PahekoDatabase::get()->prepare(
            'SELECT last_refresh FROM plugin_oidc_search_state WHERE search_id = :sid'
        );
        $stmt->execute(['sid' => $searchId]);
        $last = $stmt->fetchColumn();

        if (!$last || strtotime($last) < time() - Config::get('SEARCH_REFRESH_TOLERANCE')) {
            self::refreshSearch($searchId);
        }
    }

    private static function refreshSearch(int $searchId): void
    {
        $logger = Logger::get();
        try {
            $secret = self::getHmacSecret();
        } catch (\Throwable $e) {
            $logger->error('Failed to get HMAC secret', ['exception' => $e]);
            return;
        }

        $ts  = time();
        $msg = $searchId . '|' . $ts;
        $sig = hash_hmac('sha256', $msg, $secret);

        $url = Config::get('PAHEKO_REFRESH_URL')
             . '?search_id=' . urlencode($searchId)
             . '&ts=' . $ts
             . '&sig=' . $sig;

        $logger->info('Paheko search refresh triggered', ['url' => $url]);

        $ctx = stream_context_create(['http' => ['method' => 'GET', 'timeout' => 5, 'ignore_errors' => true]]);
        $fp = @fopen($url, 'r', false, $ctx);
        if (!$fp) {
            $error = error_get_last();
            $logger->error('Paheko refresh unreachable', ['message' => $error['message'] ?? 'Unknown']);
            return;
        }
        $headers = get_headers($url, 1);
        $httpCode = (int)substr($headers[0], 9, 3);
        fclose($fp);

        if ($httpCode !== 204) {
            $logger->warning('Paheko refresh failed', ['http_code' => $httpCode]);
        }
    }

    public static function findById(int $userId): ?array
    {
        $stmt = PahekoDatabase::get()->prepare(
            'SELECT id, nom, email FROM users WHERE id = :id'
        );
        $stmt->execute(['id' => $userId]);
        return $stmt->fetch() ?: null;
    }

    public static function findAuthorizedUser(
        string $login,
        string $clientIdentifier,
        string $scopeString,
        string $redirectUri
    ): ?UserEntityInterface {
        $stmt = PahekoDatabase::get()->prepare('SELECT id FROM users WHERE email = :email');
        $stmt->execute(['email' => $login]);
        $userId = $stmt->fetchColumn();
        if (!$userId) return null;

        $requestedScopes = preg_split('/\s+/', trim($scopeString)) ?: [];
        if (!self::isAuthorized((int)$userId, $clientIdentifier, $redirectUri, $requestedScopes)) {
            return null;
        }

        return new UserEntity((string)$userId);
    }
}

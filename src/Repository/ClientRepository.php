<?php

namespace OIDC\Repository;

use League\OAuth2\Server\Repositories\ClientRepositoryInterface;
use League\OAuth2\Server\Entities\ClientEntityInterface;
use OIDC\Entity\ClientEntity;
use OIDC\Database\PahekoDatabase;
use OIDC\Security\Logger;

final class ClientRepository implements ClientRepositoryInterface
{
    /**
     * Fetch a ClientEntity by identifier.
     */
    public function getClientEntity(string $clientIdentifier): ?ClientEntityInterface
    {
        try {
            $stmt = PahekoDatabase::get()->prepare(
                'SELECT oauth_client_id, client_name, redirect_uris_json, is_confidential
                 FROM plugin_oidc_view_clients_authorizations
                 WHERE oauth_client_id = :id
                   AND client_enabled = 1'
            );
            $stmt->execute(['id' => $clientIdentifier]);
            $row = $stmt->fetch();

            if (!$row) {
                Logger::get()->notice('Client not found', ['client_id' => $clientIdentifier]);
                return null;
            }

            $redirectUris = json_decode($row['redirect_uris_json'], true) ?? [$row['redirect_uris_json']];

            return new ClientEntity(
                identifier: $row['oauth_client_id'],
                name: $row['client_name'],
                redirectUris: $redirectUris,
                confidential: (bool)$row['is_confidential']
            );
        } catch (\Throwable $e) {
            Logger::get()->error('Failed to fetch client entity', [
                'client_id' => $clientIdentifier,
                'exception' => $e,
            ]);
            return null;
        }
    }

    /**
     * Validate client credentials.
     */
    public function validateClient(
        string $clientIdentifier,
        ?string $clientSecret,
        string|null $grantType // Grant types are enforced by the authorization server
    ): bool {
        try {
            $stmt = PahekoDatabase::get()->prepare(
                'SELECT client_secret_hash
                 FROM plugin_oidc_clients
                 WHERE client_id = :id
                   AND enabled = 1'
            );
            $stmt->execute(['id' => $clientIdentifier]);
            $row = $stmt->fetch();

            if (!$row) {
                Logger::get()->warning('Client validation failed – not found', ['client_id' => $clientIdentifier]);
                return false;
            }

            $hasSecret = !empty($row['client_secret_hash']);

            if ($hasSecret) {
                if ($clientSecret === null) {
                    Logger::get()->warning('Confidential client missing secret', ['client_id' => $clientIdentifier]);
                    return false;
                }

                $valid = password_verify($clientSecret, $row['client_secret_hash']);
                if (!$valid) {
                    Logger::get()->warning('Invalid client secret', ['client_id' => $clientIdentifier]);
                }
                return $valid;
            }

            // Public client (no secret) → PKCE only
            $valid = $clientSecret === null;
            if (!$valid) {
                Logger::get()->warning('Public client provided secret', ['client_id' => $clientIdentifier]);
            }

            return $valid;
        } catch (\Throwable $e) {
            Logger::get()->error('Failed to validate client', [
                'client_id' => $clientIdentifier,
                'exception' => $e,
            ]);
            return false;
        }
    }
}

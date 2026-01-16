<?php

namespace OIDC\Repository;

use League\OAuth2\Server\Repositories\ScopeRepositoryInterface;
use League\OAuth2\Server\Entities\ClientEntityInterface;
use League\OAuth2\Server\Entities\ScopeEntityInterface;
use OIDC\Entity\ScopeEntity;
use OIDC\Database\PahekoDatabase;
use OIDC\Security\Logger;

final class ScopeRepository implements ScopeRepositoryInterface
{
    /**
     * Return a ScopeEntity by its identifier.
     */
    public function getScopeEntityByIdentifier(string $identifier): ?ScopeEntityInterface
    {
        if ($identifier === '') {
            Logger::get()->warning('Empty scope requested');
            return null;
        }

        return new ScopeEntity($identifier);
    }

    /**
     * Finalize requested scopes for a client/user/grant.
     */
    public function finalizeScopes(
        array $scopes,
        string $grantType,
        ClientEntityInterface $clientEntity,
        ?string $userIdentifier = null,
        ?string $authCodeId = null
    ): array {
        try {
            $stmt = PahekoDatabase::get()->prepare(
                'SELECT DISTINCT je.value
                 FROM plugin_oidc_authorizations a
                 JOIN json_each(a.scopes) je
                 WHERE a.client_id = (
                     SELECT id FROM plugin_oidc_clients WHERE client_id = :cid
                 )
                   AND a.enabled = 1'
            );
            $stmt->execute(['cid' => $clientEntity->getIdentifier()]);

            $allowed = array_column($stmt->fetchAll(), 'value');

            // openid must always be present for authorization_code
            if ($grantType === 'authorization_code' && !in_array('openid', $allowed, true)) {
                Logger::get()->error('Mandatory openid scope missing for client', [
                    'client_id' => $clientEntity->getIdentifier()
                ]);
                throw new \RuntimeException('openid scope is mandatory');
            }

            $finalScopes = array_values(array_filter(
                $scopes,
                static fn(ScopeEntityInterface $s) => in_array($s->getIdentifier(), $allowed, true)
            ));

            Logger::get()->debug('Finalized scopes', [
                'client_id' => $clientEntity->getIdentifier(),
                'requested' => array_map(fn($s) => $s->getIdentifier(), $scopes),
                'allowed'   => $allowed,
                'final'     => array_map(fn($s) => $s->getIdentifier(), $finalScopes),
            ]);

            return $finalScopes;
        } catch (\Throwable $e) {
            Logger::get()->error('Failed to finalize scopes', [
                'client_id' => $clientEntity->getIdentifier(),
                'exception' => $e,
            ]);
            throw $e;
        }
    }
}

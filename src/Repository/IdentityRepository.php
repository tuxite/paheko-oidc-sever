<?php

namespace OIDC\Repository;

use OpenIDConnectServer\Repositories\IdentityProviderInterface;
use League\OAuth2\Server\Entities\UserEntityInterface;
use OIDC\Entity\UserEntity;
use OIDC\Entity\OIDCUserEntity;
use OIDC\Database\PahekoDatabase;

use OIDC\Security\Logger;

final class IdentityRepository implements IdentityProviderInterface
{
    /**
     * Return a UserEntityInterface by identifier (for OpenID Connect)
     */
    public function getUserEntityByIdentifier(mixed $identifier): ?UserEntityInterface
    {
        $user = $this->loadUserFromPaheko($identifier);
        if (!$user) {
            Logger::get()->warning('User not found for OIDC identifier', ['identifier' => $identifier]);
            return null;
        }

        return new OIDCUserEntity($user);
    }

    /**
     * Load user details from Paheko database.
     */
    public function loadUserFromPaheko(mixed $identifier): ?UserEntityInterface
    {
        try {
            $stmt = PahekoDatabase::get()->prepare(
                'SELECT id, nom, email
                 FROM users
                 WHERE id = :id'
            );
            $stmt->execute(['id' => (int)$identifier]);
            $row = $stmt->fetch();
        } catch (\Throwable $e) {
            Logger::get()->error('Paheko database query failed', [
                'identifier' => $identifier,
                'exception'  => $e,
            ]);
            return null;
        }

        if (!$row) {
            Logger::get()->notice('Paheko user not found', ['identifier' => $identifier]);
            return null;
        }

        return new UserEntity(
            (string)$row['id'],
            [
                'preferred_username' => $row['email'],
                'email'              => $row['email'],
                'name'               => $row['nom'], // ou champ dédié si disponible
            ]
        );
    }
}

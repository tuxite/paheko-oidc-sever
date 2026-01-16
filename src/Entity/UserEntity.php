<?php

// namespace OIDC\Entity;

// use League\OAuth2\Server\Entities\UserEntityInterface;

// final class UserEntity implements UserEntityInterface
// {
//     /**
//      * @param string $id     Identifiant unique OIDC (sub)
//      * @param array  $claims Claims OIDC normalisés (email, name, etc.)
//      */
//     public function __construct(
//         private readonly string $id,
//         private readonly array $claims = []
//     ) {}

//     /**
//      * OIDC "sub"
//      */
//     public function getIdentifier(): string
//     {
//         return $this->id;
//     }

//     /**
//      * Claims OIDC associés à l'utilisateur
//      *
//      * Exemple :
//      * [
//      *   'email' => 'user@example.org',
//      *   'email_verified' => true,
//      *   'name' => 'Jean Dupont'
//      * ]
//      */
//     public function getClaims(): array
//     {
//         return $this->claims;
//     }

//     /**
//      * Accès sûr à un claim
//      */
//     public function getClaim(string $name): mixed
//     {
//         return $this->claims[$name] ?? null;
//     }
// }


// <?php

namespace OIDC\Entity;

use League\OAuth2\Server\Entities\UserEntityInterface;

final class UserEntity implements UserEntityInterface
{
    /**
     * @param string $id     Identifiant unique OIDC (sub)
     * @param array  $claims Claims OIDC normalisés
     */
    public function __construct(
        private readonly string $id,
        private readonly array $claims = []
    ) {}

    /**
     * OIDC "sub"
     */
    public function getIdentifier(): string
    {
        return $this->id;
    }

    /**
     * Claims OIDC associés à l'utilisateur
     */
    public function getClaims(): array
    {
        return $this->claims;
    }

    /**
     * Accès sûr à un claim
     */
    public function getClaim(string $name): mixed
    {
        return $this->claims[$name] ?? null;
    }

    /**
     * Nom affiché (profile.name → preferred_username → sub)
     */
    public function getDisplayName(): string
    {
        return (string) (
            $this->claims['name']
            ?? $this->claims['preferred_username']
            ?? $this->id
        );
    }

    /**
     * Adresse email (si fournie)
     */
    public function getEmail(): ?string
    {
        $email = $this->claims['email'] ?? null;

        return is_string($email) && $email !== ''
            ? $email
            : null;
    }
}

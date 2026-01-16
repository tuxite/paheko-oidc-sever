<?php

namespace OIDC\Entity;

use League\OAuth2\Server\Entities\ClientEntityInterface;

final class ClientEntity implements ClientEntityInterface
{
    private array $redirectUris;
    private string $name;
    private string $identifier;
    private bool $confidential;
    private ?string $secretHash;

    /**
     * @param string      $identifier    Identifiant unique du client
     * @param string      $name          Nom du client
     * @param array       $redirectUris  Liste des redirect URIs
     * @param bool        $confidential  True si client confidentiel
     * @param string|null $secretHash    Hash du client secret (si confidentiel)
     */
    public function __construct(
        string $identifier,
        string $name,
        array $redirectUris = [],
        bool $confidential = false,
        ?string $secretHash = null
    ) {
        $this->identifier    = $identifier;
        $this->name          = $name;
        $this->redirectUris  = $redirectUris;
        $this->confidential  = $confidential;
        $this->secretHash    = $secretHash;
    }

    public function getIdentifier(): string
    {
        return $this->identifier;
    }

    public function getName(): string
    {
        return $this->name;
    }

    public function getRedirectUri(): array
    {
        return $this->redirectUris;
    }

    public function isConfidential(): bool
    {
        return $this->confidential;
    }

    public function getSecretHash(): ?string
    {
        return $this->secretHash;
    }

    /**
     * Détermine si le client supporte un grant spécifique.
     * Pour l'instant, uniquement "authorization_code".
     */
    public function supportsGrant(string $grantType): bool
    {
        return $grantType === 'authorization_code';
    }
}

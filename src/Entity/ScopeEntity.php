<?php

namespace OIDC\Entity;

use League\OAuth2\Server\Entities\ScopeEntityInterface;

final class ScopeEntity implements ScopeEntityInterface
{
    private array $metadata = [];

    public function __construct(
        private readonly string $identifier
    ) {}

    public function getIdentifier(): string
    {
        return $this->identifier;
    }

    public function jsonSerialize(): string
    {
        return $this->identifier;
    }

    public function getMetadata(): array
    {
        return $this->metadata;
    }
}

<?php

namespace OIDC\Entity;

use OpenIDConnectServer\Entities\ClaimSetEntityInterface;
use League\OAuth2\Server\Entities\UserEntityInterface;

use OIDC\Entity\UserEntity;

final class OIDCUserEntity implements
    UserEntityInterface,
    ClaimSetEntityInterface
{
    public function __construct(
        private UserEntity $user
    ) {}

    // OAuth
    public function getIdentifier(): string
    {
        return $this->user->getIdentifier();
    }

    // OIDC (exigé par steverhoades)
    public function getScope(): string
    {
        return 'openid';
    }

    public function getClaims(): array
    {
        return $this->user->getClaims();
    }
}

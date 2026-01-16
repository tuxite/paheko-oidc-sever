<?php

namespace OIDC\Entity;

use League\OAuth2\Server\Entities\AuthCodeEntityInterface;
use League\OAuth2\Server\Entities\Traits\AuthCodeTrait;
use League\OAuth2\Server\Entities\Traits\EntityTrait;
use League\OAuth2\Server\Entities\Traits\TokenEntityTrait;

final class AuthCodeEntity implements AuthCodeEntityInterface
{
    use EntityTrait;
    use TokenEntityTrait;
    use AuthCodeTrait;

     /** PKCE */
    protected ?string $codeChallenge = null;
    protected ?string $codeChallengeMethod = null;

    public function setCodeChallenge(?string $codeChallenge): void
    {
        $this->codeChallenge = $codeChallenge;
    }

    public function getCodeChallenge(): ?string
    {
        return $this->codeChallenge;
    }

    public function setCodeChallengeMethod(string $method): void
    {
        if (!in_array($method, ['plain','S256'], true)) {
            throw new \InvalidArgumentException('Invalid PKCE method');
        }
        $this->codeChallengeMethod = $method;
    }

    public function getCodeChallengeMethod(): ?string
    {
        return $this->codeChallengeMethod;
    }

    public function isExpired(): bool {
        return $this->getExpiryDateTime()->getTimestamp() < time();
    }
}

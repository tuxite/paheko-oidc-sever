<?php
/**
 * Cryptographic key helper.
 *
 * Responsibilities:
 * - Load RSA keys
 * - Generate deterministic OIDC kid
 * - Expose public key as JWKS
 *
 * Design choices:
 * - kid is derived from RSA modulus + exponent (stable across restarts)
 * - Static caching to avoid repeated OpenSSL calls
 */
namespace OIDC\Security;

use OIDC\Config;

final class Keys
{
    private static ?array $rsaDetails = null;
    private static ?string $kid = null;

    /**
     * Détails RSA OpenSSL
     */
    private static function rsaDetails(): array
    {
        if (self::$rsaDetails !== null) {
            return self::$rsaDetails;
        }

        $path = Config::get('PUBLIC_KEY_PATH');

        if (!is_readable($path)) {
            throw new \RuntimeException("Public key not readable: {$path}");
        }

        $keyData = file_get_contents($path);

        $publicKey = openssl_pkey_get_public($keyData);

        if ($publicKey === false) {
            throw new \RuntimeException('Unable to load public key');
        }

        $details = openssl_pkey_get_details($publicKey);

        if ($details === false || !isset($details['rsa'])) {
            throw new \RuntimeException('Invalid RSA public key');
        }

        return self::$rsaDetails = $details['rsa'];
    }

    /**
     * kid OIDC déterministe
     */
    public static function kid(): string
    {
        if (self::$kid !== null) {
            return self::$kid;
        }

        $rsa = self::rsaDetails();; // ['n' => ..., 'e' => ...]

        // $rsa['n'] and $rsa['e'] are binary strings as returned by OpenSSL
        return self::$kid = 'rsa-' . substr(
            hash('sha256', $rsa['n'] . $rsa['e']),
            0,
            16
        );
    }
    public static function privateKeyPath(): string
    {
        return __DIR__ . '/../../data/keys/private.key';
    }

    public static function publicKeyPath(): string
    {
        return __DIR__ . '/../../data/keys/public.key';
    }

    public static function encryptionKey(): string
    {
        return Config::get('ENCRYPTION_KEY');
    }

    /**
     * JWK public (JWKS-compatible)
     */
    public static function publicJwk(): array
    {
        $rsa = self::rsaDetails();

        return [
            'kty' => 'RSA',
            'use' => 'sig',
            'alg' => 'RS256',
            'kid' => self::kid(),
            'n'   => self::b64url($rsa['n']),
            'e'   => self::b64url($rsa['e']),
        ];
    }

    private static function b64url(string $data): string
    {
        return rtrim(strtr(base64_encode($data), '+/', '-_'), '=');
    }

}

<?php
require_once __DIR__ . '/../../src/bootstrap.php';

use OIDC\Config;
use OIDC\Security\Logger;

$logger = Logger::get();
$logger->info('OIDC discovery requested', ['ip' => $_SERVER['REMOTE_ADDR'] ?? 'unknown']);

header('Cache-Control: public, max-age=600');
header('Content-Type: application/json; charset=utf-8');

try {
    echo json_encode([
        'issuer' => Config::get('ISSUER'),

        'authorization_endpoint' => Config::get('ISSUER') . '/authorize',
        'token_endpoint'         => Config::get('ISSUER') . '/token',
        'userinfo_endpoint'      => Config::get('ISSUER') . '/userinfo',
        'jwks_uri'               => Config::get('ISSUER') . '/jwks',

        'response_types_supported' => ['code'],
        'grant_types_supported'    => ['authorization_code'],
        'subject_types_supported'  => ['public'],

        'id_token_signing_alg_values_supported' => ['RS256'],
        'token_endpoint_auth_methods_supported' => [
            // 'none' not supported, Nextcloud compatibility only
            "client_secret_post",
            "client_secret_basic"
        ],

        'scopes_supported' => ['openid', 'profile', 'email'],

        'claims_supported' => [
            'sub',
            'iss',
            'aud',
            'exp',
            'iat',
            'nonce',
            'email',
            'preferred_username'
        ],

        'userinfo_endpoint_auth_methods_supported' => ['bearer'],

        'code_challenge_methods_supported' => ['S256'],
    ], JSON_THROW_ON_ERROR);
} catch (\Throwable $e) {
    $logger->error('OIDC discovery failed', ['exception' => $e]);
    http_response_code(500);
    echo json_encode([
        'error' => 'server_error',
        'error_description' => 'OIDC discovery unavailable'
    ]);
}

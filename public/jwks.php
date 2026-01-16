<?php
// JWKS endpoint
// Exposes the public RSA key in RFC 7517 format
// Used by OIDC clients to validate ID Tokens
require __DIR__ . '/../src/bootstrap.php';

use OIDC\Security\Keys;
use OIDC\Security\Logger;

$logger = Logger::get();

$kid = Keys::kid();
header('ETag: "' . $kid . '"');
header('Cache-Control: public, max-age=3600');
header('Content-Type: application/json; charset=utf-8');

try {
    $jwk = Keys::publicJwk();
    $logger->info('JWKS request served', ['kid' => $kid]);
    echo json_encode(['keys' => [$jwk]], JSON_THROW_ON_ERROR);
} catch (Throwable $e) {
    $logger->error('Failed to serve JWKS', [
        'exception' => $e,
        'kid' => $kid
    ]);
    http_response_code(500);
    echo json_encode([
        'error' => 'server_error',
        'error_description' => 'JWKS unavailable'
    ]);
}

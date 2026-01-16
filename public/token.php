<?php

use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;

use OIDC\Security\Logger;
use OIDC\Security\RateLimiter;
use OIDC\Security\RateLimitExceededException;
use OIDC\AuthorizationServerFactory;

$app->post('/token', function (
    ServerRequestInterface $request,
    ResponseInterface $response
) {
    $logger = Logger::get();

    $ip = $_SERVER['REMOTE_ADDR'] ?? 'unknown';
    $parsedBody = (array) $request->getParsedBody();
    $clientId = $parsedBody['client_id'] ?? 'unknown';

    try {
        RateLimiter::check('token:' . $ip);
        $logger->info('Token request allowed by rate limiter', [
            'client_id' => $clientId,
            'ip' => $ip
        ]);
    } catch (RateLimitExceededException $e) {
        $logger->warning('Token request rate limit exceeded', [
            'client_id' => $clientId,
            'ip' => $ip,
            'retry_after' => $e->retryAfter
        ]);
        $response = $response
            ->withStatus(429)
            ->withHeader('Retry-After', (string) $e->retryAfter)
            ->withHeader('Content-Type', 'application/json; charset=utf-8');
        $response->getBody()->write(json_encode([
                'error' => 'too_many_requests'
            ]));
    }


    $server = AuthorizationServerFactory::create();

    $response = $response
        ->withHeader('Cache-Control', 'no-store')
        ->withHeader('Pragma', 'no-cache')
        ->withHeader('Content-Type', 'application/json; charset=utf-8');

    try {
        $logger->info('Processing token request', [
            'client_id' => $clientId,
            'ip' => $ip
        ]);
        return $server->respondToAccessTokenRequest($request, $response);
    } catch (\League\OAuth2\Server\Exception\OAuthServerException $e) {
        $logger->warning('OAuth token request failed', [
            'client_id' => $clientId,
            'ip' => $ip,
            'error_type' => $e->getErrorType(),
            'error_description' => $e->getMessage()
        ]);
        return $e->generateHttpResponse($response);
    } catch (Throwable $e) {
        $logger->error('Unexpected server error during token request', [
            'client_id' => $clientId,
            'ip' => $ip,
            'exception' => $e
        ]);
        $response = $response
            ->withStatus(500)
            ->withHeader('Content-Type', 'application/json; charset=utf-8');

        $response->getBody()->write(json_encode([
            'error' => 'server_error',
            'error_description' => 'Internal server error',
        ]));

        return $response;
    }
});

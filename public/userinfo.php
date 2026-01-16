<?php

use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;

use OIDC\ResourceServerFactory;
use OIDC\Repository\UserRepository;

use OIDC\Security\Logger;

$app->get('/userinfo', function (
    ServerRequestInterface $request,
    ResponseInterface $response
) {
    $logger = Logger::get();
    $ip = $_SERVER['REMOTE_ADDR'] ?? 'unknown';

    $server = ResourceServerFactory::create();

    $response = $response
        ->withHeader('Cache-Control', 'no-store')
        ->withHeader('Pragma', 'no-cache')
        ->withHeader('Content-Type', 'application/json; charset=utf-8');

    try {
        $request = $server->validateAuthenticatedRequest($request);

        $userId = (int) $request->getAttribute('oauth_user_id');
        $scopes = $request->getAttribute('oauth_scopes') ?? [];

        $user = UserRepository::findById($userId);
        if (!$user) {
            $logger->warning('User not found in /userinfo', [
                'user_id' => $userId,
                'ip' => $ip
            ]);
            throw new RuntimeException('User not found');
        }

        $claims = [
            'sub' => (string) $user['id'],
        ];

        if (in_array('email', $scopes, true)) {
            $claims['email'] = $user['email'];
        }

        if (in_array('profile', $scopes, true)) {
            $claims['preferred_username'] = $user['email'];
        }

        $logger->info('Userinfo request successful', [
            'user_id' => $userId,
            'scopes' => $scopes,
            'ip' => $ip
        ]);

        $response->getBody()->write(
            json_encode($claims, JSON_THROW_ON_ERROR)
        );

        return $response->withHeader('Content-Type', 'application/json; charset=utf-8');
    } catch (\League\OAuth2\Server\Exception\OAuthServerException $e) {
        $logger->warning('Invalid token in /userinfo', [
            'error_type' => $e->getErrorType(),
            'error_description' => $e->getMessage(),
            'ip' => $ip
        ]);
        $response = $response
            ->withStatus(401)
            ->withHeader('Content-Type', 'application/json; charset=utf-8');
        $response->getBody()->write(json_encode([
                'error' => 'invalid_token',
                'error_description' => $e->getMessage(),
            ]));
        return $response;
    } catch (\Throwable $e) {
        $logger->error('Unexpected server error in /userinfo', [
            'exception' => $e,
            'ip' => $ip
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

<?php

use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;

use League\OAuth2\Server\Exception\OAuthServerException;

use OIDC\Security\Logger;
use OIDC\Security\RateLimiter;
use OIDC\Security\RateLimitExceededException;
use OIDC\Repository\UserRepository;
use OIDC\AuthorizationServerFactory;

define("CSP", "default-src 'none'; "
            . "style-src 'self' 'unsafe-inline'; "
            . "script-src 'self' 'unsafe-inline'; "
            . "img-src 'self'; "
            . "base-uri 'none'; "
            . "frame-ancestors 'none'");

function withAuthorizeSecurityHeaders(ResponseInterface $response): ResponseInterface
{
    return $response
        ->withHeader('X-Frame-Options', 'DENY')
        ->withHeader('X-Content-Type-Options', 'nosniff')
        ->withHeader('Referrer-Policy', 'no-referrer')
        ->withHeader('Content-Security-Policy', CSP);
}

function renderErrorPage(ResponseInterface $response, string $title, string $message): ResponseInterface
{
    $response = withAuthorizeSecurityHeaders($response);
    $html = require __DIR__ . '/../templates/error.php';
    $response->getBody()->write($html);
    return $response;
}

$app->map(['GET', 'POST'], '/authorize', function (
    ServerRequestInterface $request,
    ResponseInterface $response
) {
    $logger = Logger::get();

    $server = AuthorizationServerFactory::create();

    /*
    |--------------------------------------------------------------------------
    | Étape 1 : affichage formulaire
    |--------------------------------------------------------------------------
    */
    if ($request->getMethod() === 'GET') {
        try {
            $authRequest = $server->validateAuthorizationRequest($request);
            $_SESSION['oidc_auth_request'] = $authRequest;

            $logger->info('Authorization request validated', [
                'client_id' => $authRequest->getClient()->getIdentifier(),
                'redirect_uri' => (string) $authRequest->getRedirectUri(),
                'scopes' => array_map(fn($s) => $s->getIdentifier(), $authRequest->getScopes()),
            ]);
        } catch (OAuthServerException $e) {
            $logger->warning('OAuth validation failed (GET)', ['exception' => $e]);
            return $e->generateHttpResponse($response);
        } catch (\Throwable $e) {
            // vraie erreur serveur
            $logger->error('Unexpected error validating authorization request (GET)', ['exception' => $e]);
            return renderErrorPage(
                $response->withStatus(500),
                'Erreur interne',
                'Une erreur inattendue est survenue.'
            );
        }

        if (empty($_SESSION['csrf_token'])) {
            $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
        }

        $response = withAuthorizeSecurityHeaders($response);
        $version = \OIDC\Config::appFullVersion();
        if (\OIDC\Config::get('DEBUG')){
            $version .= " [DEBUG]";
        }
        $html = require __DIR__ . '/../templates/authorize_form.php';
        $response->getBody()->write($html);
        return $response;
    }

    /*
    |--------------------------------------------------------------------------
    | Étape 2 : validation utilisateur
    |--------------------------------------------------------------------------
    */
    if (!isset($_SESSION['oidc_auth_request'])) {
        $logger->warning("No SESSION OIDC_Auth_Request");
        return renderErrorPage(
                $response->withStatus(400),
                'Request Error',
                'Invalid or expired session.'
            );
    }

    $authRequest = $_SESSION['oidc_auth_request'];

    $data = (array) $request->getParsedBody();

    if (
        empty($data['csrf_token']) ||
        empty($_SESSION['csrf_token']) ||
        !hash_equals($_SESSION['csrf_token'], $data['csrf_token'])
    ) {
        $logger->warning("Invalid CSRF token", ['client_id' => $authRequest->getClient()->getIdentifier()]);
        return renderErrorPage(
            $response->withStatus(400),
            'Invalid request',
            'Your session has expired. Please retry.'
        );
    }

    $ip = $_SERVER['REMOTE_ADDR'] ?? 'unknown';
    $clientId = $authRequest->getClient()->getIdentifier();

    $key = hash('sha256', $ip . '|' . $clientId);

    try {
        RateLimiter::check($key);
    } catch (RateLimitExceededException $e) {
        $logger->warning('Rate limit exceeded', ['ip' => $ip, 'client_id' => $clientId, 'retry_after' => $e->retryAfter]);
        $response = $response
            ->withStatus(429)
            ->withHeader('Retry-After', (string) $e->retryAfter)
            ->withHeader('Content-Type', 'application/json; charset=utf-8');
        $response->getBody()->write(json_encode([
                'error' => 'too_many_requests'
            ]));
        return $response;
    }

    $user = UserRepository::authenticate(
        trim($data['email'] ?? ''),
        $data['password'] ?? ''
    );

    if (!$user) {
        $logger->warning('Authentication failed', [
            'client_id' => $clientId,
            'email' => $data['email'] ?? null,
            'ip' => $ip
        ]);
        return renderErrorPage(
                $response->withStatus(401),
                'Request Error',
                'Unauthorized user. Check your credentials.'
            );
    }

    $logger->info('User authenticated', [
        'client_id' => $clientId,
        'user_id'   => $user->getIdentifier(),
        'ip'        => $ip
    ]);

    $authRequest->setUser($user);

    $authorized = UserRepository::isAuthorized(
        (int) $user->getIdentifier(),
        $authRequest->getClient()->getIdentifier(),
        (string) $authRequest->getRedirectUri(),
        array_map(fn($s) => $s->getIdentifier(), $authRequest->getScopes())
    );

    $authRequest->setAuthorizationApproved($authorized);

    $logger->info('Authorization decision', [
        'client_id' => $clientId,
        'user_id' => $user->getIdentifier(),
        'authorized' => $authorized
    ]);


    try {
        $logger->info('Completing authorization request', ['client_id' => $clientId, 'user_id' => $user->getIdentifier()]);
        $response = $server->completeAuthorizationRequest($authRequest, $response);
        $response = $response->withoutHeader('Content-Security-Policy');
        return $response;
    } catch (OAuthServerException $e) {
        $logger->warning('OAuthServerException during completion', ['exception' => $e]);
        return  $e->generateHttpResponse($response);
    } catch (\Throwable $e) {
        $logger->error('Unexpected error completing authorization request', ['exception' => $e]);
        return renderErrorPage(
            $response->withStatus(500),
            'Erreur interne',
            'Une erreur inattendue est survenue.'
        );
    } finally {
        unset($_SESSION['oidc_auth_request'], $_SESSION['csrf_token']);
    }
    });

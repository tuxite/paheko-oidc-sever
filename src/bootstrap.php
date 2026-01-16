<?php
/*
|--------------------------------------------------------------------------
| Bootstrap commun (sans session)
|--------------------------------------------------------------------------
| Ce fichier est utilisé par des endpoints stateless (JWKS, discovery).
| Ne PAS appeler session_start() ici.
*/
declare(strict_types=1);

/*
|--------------------------------------------------------------------------
| Autoload Composer
|--------------------------------------------------------------------------
*/
require_once __DIR__ . '/../vendor/autoload.php';

/*
|--------------------------------------------------------------------------
| Environnement PHP (mutualisé-friendly)
|--------------------------------------------------------------------------
*/
ini_set('display_errors', '0');
ini_set('log_errors', '1');
error_reporting(E_ALL);

/*
|--------------------------------------------------------------------------
| Sécurité des sessions
|--------------------------------------------------------------------------
*/
ini_set('session.use_strict_mode', '1');
ini_set('session.use_only_cookies', '1');
ini_set('session.cookie_secure', '1');     // HTTPS obligatoire
ini_set('session.cookie_httponly', '1');
ini_set('session.cookie_samesite', 'Lax');
ini_set('session.cookie_path', '/');

/*
|--------------------------------------------------------------------------
| Configuration globale
|--------------------------------------------------------------------------
*/
use OIDC\Config;

// 1️⃣ Charger + auto-provisionner (clé, DB, RSA)
Config::load();

// 2️⃣ Vérifier la cohérence (fail fast)
Config::validate(strict: !Config::get('DEBUG'));

/*
|--------------------------------------------------------------------------
| Headers HTTP de base (hardening)
|--------------------------------------------------------------------------
*/
header('X-Frame-Options: DENY');
header('X-Content-Type-Options: nosniff');
header('Referrer-Policy: no-referrer');
header('Permissions-Policy: geolocation=(), microphone=(), camera=()');
header(
    "Content-Security-Policy: default-src 'none'; "
  . "form-action 'self'; "
  . "frame-ancestors 'none'; "
  . "base-uri 'none'"
);

// header('Access-Control-Allow-Origin: *');
// header('Access-Control-Allow-Headers: Content-Type, Authorization');
// header('Access-Control-Allow-Methods: POST, OPTIONS');;

// HSTS uniquement si HTTPS effectif
if (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') {
    header('Strict-Transport-Security: max-age=31536000; includeSubDomains');
}

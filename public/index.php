<?php

require __DIR__ . '/../src/bootstrap.php';

use Slim\Factory\AppFactory;

use OIDC\Config; // Theoretically called by bootstrap.php

/*
|--------------------------------------------------------------------------
| Session (uniquement pour endpoints interactifs)
|--------------------------------------------------------------------------
*/
session_start();

$app = AppFactory::create();
$app->addRoutingMiddleware();
$app->addErrorMiddleware(Config::get('DEBUG'), true, true);

/*
|--------------------------------------------------------------------------
| Routes OIDC
|--------------------------------------------------------------------------
*/

require __DIR__ . '/authorize.php';
require __DIR__ . '/token.php';
require __DIR__ . '/userinfo.php';

$app->run();

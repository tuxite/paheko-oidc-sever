<?php
// src/Config.dist.php
return [
    'ISSUER' => 'https://auth.example.com',

    'PAHEKO_REFRESH_URL'   => 'https://paheko.local/refresh',
    'PAHEKO_DATABASE_PATH' => '/var/lib/paheko/paheko.db',

    'DB_PATH' => __DIR__ . '/../data/oidc.sqlite',

    'AUTH_CODE_TTL'    => 'PT5M',
    'ACCESS_TOKEN_TTL' => 'PT1H',
    'REFRESH_TTL'      => 'P30D',

    'PRIVATE_KEY_PATH' => __DIR__ . '/../data/keys/private.key',
    'PUBLIC_KEY_PATH'  => __DIR__ . '/../data/keys/public.key',

    'SEARCH_REFRESH_TOLERANCE' => 7200,
    'DEBUG' => true,

    // Logger
    'LOG_DIR'         => __DIR__ . '/../log',
    'LOG_LEVEL'       => 4,  // DEBUG: 7, EMERGENCY: 0 - Default: Warning
    'LOG_RETAIN_DAYS' => 30,
    'LOG_MAX_SIZE'    => 5_000_000,
    'LOG_STDOUT'      => false,

    // volontairement vide
    'ENCRYPTION_KEY'  => null,

    // Version
    'APP_NAME'    => 'Paheko OIDC Server',
    'APP_VERSION' => '0.2.0',
];

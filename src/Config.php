<?php

namespace OIDC;

final class Config
{
    private static array $config;

    public static function load(): void
    {
        if (isset(self::$config)) {
            return;
        }

        $dist = require __DIR__ . '/Config.dist.php';

        $localFile = __DIR__ . '/Config.local.php';
        $local = file_exists($localFile) ? require $localFile : [];

        self::$config = array_replace($dist, $local);

        self::ensureEncryptionKey($localFile);
        self::ensureKeyPair();
        self::ensureServerDatabase();
    }

    /**
     * Persist minimal local config (only what differs from defaults).
     */
    private static function persistLocalConfig(string $file, array $values): void
    {
        $export = var_export($values, true);

        file_put_contents(
            $file,
            "<?php\nreturn $export;\n",
            LOCK_EX
        );
    }

    /**
     * Ensure ENCRYPTION_KEY exists and is persisted exactly once.
     */
    private static function ensureEncryptionKey(string $localFile): void
    {
        if (!empty(self::$config['ENCRYPTION_KEY'])) {
            return;
        }

        $key = bin2hex(random_bytes(32));
        self::$config['ENCRYPTION_KEY'] = $key;

        // Persist ONLY what must be local
        self::persistLocalConfig($localFile, [
            'ISSUER'               => self::$config['ISSUER'],
            'PAHEKO_REFRESH_URL'   => self::$config['PAHEKO_REFRESH_URL'],
            'PAHEKO_DATABASE_PATH' => self::$config['PAHEKO_DATABASE_PATH'],
            'ENCRYPTION_KEY'       => $key,
            'DEBUG'                => self::$config['DEBUG'],
        ]);
    }

    public static function get(string $key): mixed
    {
        self::load();
        return self::$config[$key] ?? null;
    }

    /* ========= App name & version helpers ========= */
    public static function appName(): string
    {
        return self::get('APP_NAME') ?? 'OIDC Server';
    }

    public static function appVersion(): string
    {
        return self::get('APP_VERSION') ?? 'dev';
    }

    public static function appFullVersion(): string
    {
        return sprintf(
            '%s %s',
            self::appName(),
            self::appVersion()
        );
    }

    /* ========= Typed helpers ========= */

    public static function issuer(): string
    {
        return self::get('ISSUER');
    }

    public static function encryptionKey(): string
    {
        return self::get('ENCRYPTION_KEY');
    }

    public static function pahekoDb(): string
    {
        return self::get('PAHEKO_DATABASE_PATH');
    }

    /* ========= Bootstrap tasks ========= */

    private static function ensureKeyPair(): void
    {
        $priv = self::get('PRIVATE_KEY_PATH');
        $pub  = self::get('PUBLIC_KEY_PATH');

        if (file_exists($priv) && file_exists($pub)) {
            return;
        }

        if (!extension_loaded('openssl')) {
            throw new \RuntimeException('OpenSSL extension required');
        }

        $res = openssl_pkey_new([
            'private_key_bits' => 4096,
            'private_key_type' => OPENSSL_KEYTYPE_RSA,
        ]);

        if ($res === false) {
            throw new \RuntimeException('Failed to generate RSA keypair');
        }

        openssl_pkey_export($res, $privateKey);
        $details = openssl_pkey_get_details($res);
        $publicKey = $details['key'];

        @mkdir(dirname($priv), 0700, true);

        file_put_contents($priv, $privateKey, LOCK_EX);
        file_put_contents($pub,  $publicKey, LOCK_EX);

        chmod($priv, 0600);
        chmod($pub,  0644);
    }

    private static function ensureServerDatabase(): void
    {
        $dbPath = self::get('DB_PATH');

        if (file_exists($dbPath)) {
            return;
        }

        @mkdir(dirname($dbPath), 0700, true);

        $pdo = new \PDO('sqlite:' . $dbPath);
        $pdo->setAttribute(\PDO::ATTR_ERRMODE, \PDO::ERRMODE_EXCEPTION);

        $schemaFile = __DIR__ . '/Database/schema.sql';
        if (!file_exists($schemaFile)) {
            throw new \RuntimeException('schema.sql missing');
        }

        $sql = file_get_contents($schemaFile);

        $pdo->beginTransaction();
        $pdo->exec($sql);
        $pdo->commit();

        chmod($dbPath, 0600);
    }

    public static function validate(bool $strict = true): void
    {
        self::load();
        $errors = [];

        /* ---------- ISSUER ---------- */
        $issuer = self::get('ISSUER');

        if (!is_string($issuer) || !filter_var($issuer, FILTER_VALIDATE_URL)) {
            $errors[] = 'ISSUER is not a valid URL';
        } elseif (!str_starts_with($issuer, 'https://')) {
            $errors[] = 'ISSUER must use HTTPS';
        }

        /* ---------- Encryption key ---------- */
        $key = self::get('ENCRYPTION_KEY');
        if (!is_string($key) || strlen(hex2bin($key) ?: '') < 32) {
            $errors[] = 'ENCRYPTION_KEY must be at least 256 bits';
        }

        /* ---------- OpenSSL ---------- */
        if (!extension_loaded('openssl')) {
            $errors[] = 'OpenSSL PHP extension is required';
        }

        /* ---------- RSA keys ---------- */
        foreach (['PRIVATE_KEY_PATH', 'PUBLIC_KEY_PATH'] as $const) {
            $path = self::get($const);
            if (!is_readable($path)) {
                $errors[] = "$const not readable ($path)";
            }
        }

        // Validate keypair consistency
        if (empty($errors)) {
            $priv = openssl_pkey_get_private(file_get_contents(self::get('PRIVATE_KEY_PATH')));
            $pub  = openssl_pkey_get_public(file_get_contents(self::get('PUBLIC_KEY_PATH')));

            if (!$priv || !$pub) {
                $errors[] = 'Invalid RSA key format';
            }
        }

        /* ---------- Server database ---------- */
        $dbPath = self::get('DB_PATH');
        if (!is_file($dbPath) || !is_readable($dbPath)) {
            $errors[] = 'OIDC server database missing or unreadable';
        }

        /* ---------- Paheko database ---------- */
        if (!is_readable(self::get('PAHEKO_DATABASE_PATH'))) {
            $errors[] = 'Paheko database not readable';
        }

        /* ---------- Logging ---------- */
        $logDir = self::get('LOG_DIR');
        if (!is_dir($logDir) || !is_writable($logDir)) {
            $errors[] = 'LOG_DIR is not writable';
        }

        /* ---------- Production sanity ---------- */
        if ($strict) {
            if (self::get('DEBUG') === true) {
                $errors[] = 'DEBUG must be false in production';
            }

            if (self::get('LOG_STDOUT') === true) {
                $errors[] = 'LOG_STDOUT should be disabled in production';
            }

            if (str_contains($issuer, 'localhost')) {
                $errors[] = 'ISSUER must not contain localhost in production';
            }
        }

        /* ---------- Verdict ---------- */
        if ($errors) {
            throw new \RuntimeException(
                "OIDC configuration invalid:\n- " . implode("\n- ", $errors)
            );
        }
    }

}

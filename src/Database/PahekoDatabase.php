<?php

namespace OIDC\Database;

use OIDC\Config;
use PDO;
use PDOException;

final class PahekoDatabase
{
    private static ?PDO $pdo = null;

    /**
     * Retourne la connexion PDO en lecture seule sur la DB Paheko
     */
    public static function get(): PDO
    {
        if (self::$pdo !== null) {
            return self::$pdo;
        }

        try {
            self::$pdo = new PDO(
                'sqlite:' . Config::get('PAHEKO_DATABASE_PATH'),
                null,
                null,
                [
                    PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
                    PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
                    PDO::ATTR_TIMEOUT => 5, // timeout en secondes
                ]
            );

            // 🔒 Lecture seule
            self::$pdo->exec("PRAGMA query_only = ON");

            // 🔧 Encodage UTF-8
            self::$pdo->exec("PRAGMA encoding = 'UTF-8'");

        } catch (PDOException $e) {
            throw new \RuntimeException(
                'Unable to connect to Paheko database: ' . $e->getMessage()
            );
        }

        return self::$pdo;
    }
}

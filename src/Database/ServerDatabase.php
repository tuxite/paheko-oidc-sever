<?php

namespace OIDC\Database;

use OIDC\Config;
use PDO;
use PDOException;

final class ServerDatabase
{
    private static ?PDO $pdo = null;

    /**
     * Retourne la connexion PDO pour la DB serveur OIDC
     */
    public static function get(): PDO
    {
        if (self::$pdo !== null) {
            return self::$pdo;
        }

        try {
            self::$pdo = new PDO(
                'sqlite:' . Config::get('DB_PATH'),
                null,
                null,
                [
                    PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
                    PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
                    PDO::ATTR_TIMEOUT => 5,
                ]
            );

            // 🔧 Journalisation WAL pour accès concurrents
            self::$pdo->exec("PRAGMA journal_mode = WAL");
            self::$pdo->exec("PRAGMA synchronous = NORMAL");
            self::$pdo->exec("PRAGMA foreign_keys = ON");

        } catch (PDOException $e) {
            throw new \RuntimeException(
                'Unable to connect to server database: ' . $e->getMessage()
            );
        }

        return self::$pdo;
    }
}

<?php

namespace OIDC\Security;

use Psr\Log\LoggerInterface;
use Psr\Log\LogLevel;
use OIDC\Config;

final class Logger implements LoggerInterface
{
    private static ?Logger $instance = null;

    private string $dir;
    private string $prefix;
    private int $retainDays;
    private int $maxFileSize;
    private string $minLevel;
    private bool $stdout;

    private const LEVEL_ORDER = [
        LogLevel::EMERGENCY => 0,
        LogLevel::ALERT     => 1,
        LogLevel::CRITICAL  => 2,
        LogLevel::ERROR     => 3,
        LogLevel::WARNING   => 4,
        LogLevel::NOTICE    => 5,
        LogLevel::INFO      => 6,
        LogLevel::DEBUG     => 7,
    ];

    private const LEVEL_FROM_INT = [
        0 => LogLevel::EMERGENCY,
        1 => LogLevel::ALERT,
        2 => LogLevel::CRITICAL,
        3 => LogLevel::ERROR,
        4 => LogLevel::WARNING,
        5 => LogLevel::NOTICE,
        6 => LogLevel::INFO,
        7 => LogLevel::DEBUG,
    ];

    private function __construct()
    {
        $this->dir         = Config::get("LOG_DIR") ?? (__DIR__ . '/../../data/logs');
        $this->prefix      = 'oidc';
        $this->retainDays  = Config::get("LOG_RETAIN_DAYS") ?? 30;
        $this->maxFileSize = Config::get("LOG_MAX_SIZE") ?? 5_000_000;

        $cfgLevel = Config::get('LOG_LEVEL');

        if (is_int($cfgLevel)) {
            $this->minLevel = self::LEVEL_FROM_INT[$cfgLevel] ?? LogLevel::WARNING;
        } elseif (is_string($cfgLevel)) {
            $this->minLevel = $cfgLevel;
        } else {
            $this->minLevel = LogLevel::WARNING;
        }

        $this->stdout      = Config::get("LOG_STDOUT") ?? false;

        if (!is_dir($this->dir)) {
            mkdir($this->dir, 0755, true);
        }

        $this->cleanupOldLogs();
    }

    public static function get(): self
    {
        if (self::$instance !== null) {
            return self::$instance;
        }
        return self::$instance = new self();
    }

    private function logFile(): string
    {
        $date = date('Y-m-d');
        $file = "{$this->dir}/{$this->prefix}-{$date}.log";

        if (file_exists($file) && filesize($file) >= $this->maxFileSize) {
            $i = 1;
            do {
                $rotated = "{$file}.{$i}";
                $i++;
            } while (file_exists($rotated));
            rename($file, $rotated);
        }

        return $file;
    }

    private function cleanupOldLogs(): void
    {
        $files = glob("{$this->dir}/{$this->prefix}-*.log") ?: [];
        $threshold = strtotime("-{$this->retainDays} days");

        foreach ($files as $file) {
            preg_match('/(\d{4}-\d{2}-\d{2})\.log/', $file, $matches);
            if (!empty($matches[1]) && strtotime($matches[1]) < $threshold) {
                @unlink($file);
            }
        }
    }

    private function enrichContext(array $context = []): array
    {
        // IP
        $context['ip'] = $_SERVER['REMOTE_ADDR'] ?? 'CLI';

        // User
        if (isset($_SESSION['oidc_user_id'])) {
            $context['user_id'] = $_SESSION['oidc_user_id'];
        }

        // Scope demandé si présent
        if (isset($_REQUEST['scope'])) {
            $context['scope'] = $_REQUEST['scope'];
        }

        return $context;
    }

    public function log($level, $message, array $context = []): void
    {
        if (self::LEVEL_ORDER[$level] > self::LEVEL_ORDER[$this->minLevel]) {
            return;
        }

        $context = $this->enrichContext($context);

        $date = date('Y-m-d H:i:s');
        $ctx  = !empty($context)
            ? json_encode($context, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE)
            : '';
        $line = "[$date] OIDC." . strtoupper($level) . ": $message $ctx\n";

        file_put_contents($this->logFile(), $line, FILE_APPEND | LOCK_EX);

        if ($this->stdout) {
            echo $line;
        }
    }

    public function emergency($message, array $context = []): void { $this->log(LogLevel::EMERGENCY, $message, $context); }
    public function alert($message, array $context = []): void     { $this->log(LogLevel::ALERT, $message, $context); }
    public function critical($message, array $context = []): void  { $this->log(LogLevel::CRITICAL, $message, $context); }
    public function error($message, array $context = []): void     { $this->log(LogLevel::ERROR, $message, $context); }
    public function warning($message, array $context = []): void   { $this->log(LogLevel::WARNING, $message, $context); }
    public function notice($message, array $context = []): void    { $this->log(LogLevel::NOTICE, $message, $context); }
    public function info($message, array $context = []): void      { $this->log(LogLevel::INFO, $message, $context); }
    public function debug($message, array $context = []): void     { $this->log(LogLevel::DEBUG, $message, $context); }
}

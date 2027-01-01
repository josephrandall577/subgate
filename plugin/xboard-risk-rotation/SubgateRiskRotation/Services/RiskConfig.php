<?php

namespace Plugin\SubgateRiskRotation\Services;

final class RiskConfig
{
    public const MODE_RECORD_ONLY = 'record_only';
    public const MODE_ROTATE_AND_ACK = 'rotate_and_ack';

    private function __construct(
        public readonly string $baseUrl,
        public readonly string $apiKey,
        public readonly string $mode,
        public readonly bool $paused,
        public readonly int $pollMinutes,
        public readonly int $maxTasksPerRun,
        public readonly int $userCooldownMinutes,
        public readonly int $connectTimeoutSeconds,
        public readonly int $requestTimeoutSeconds,
        public readonly int $retryBaseSeconds,
        public readonly int $retryMaxSeconds,
        public readonly int $ackBatchSize,
        public readonly int $retentionDays,
        public readonly bool $probeSubscriptionUrl,
        public readonly bool $allowInsecureHttp,
        public readonly ?string $error,
    ) {
    }

    public static function fromArray(array $raw): self
    {
        $allowInsecureHttp = self::toBool($raw['allow_insecure_http'] ?? false);
        $rawBaseUrl = trim((string) ($raw['subgate_base_url'] ?? ''));
        $baseUrl = self::normalizeBaseUrl($rawBaseUrl, $allowInsecureHttp);
        $apiKey = trim((string) ($raw['subgate_api_key'] ?? ''));
        $mode = (string) ($raw['mode'] ?? self::MODE_RECORD_ONLY);

        $error = null;
        if ($baseUrl === '') {
            $error = str_starts_with(strtolower($rawBaseUrl), 'http://') && !$allowInsecureHttp
                ? '非本机回环地址禁止使用明文 HTTP；请改用 HTTPS，或明确开启“允许非回环地址使用明文 HTTP”'
                : '尚未配置有效的 SubGate 后台 Base URL';
        } elseif (!in_array($mode, [self::MODE_RECORD_ONLY, self::MODE_ROTATE_AND_ACK], true)) {
            $error = '无效的运行模式';
        }

        $pollMinutes = self::boundedInt($raw['poll_minutes'] ?? 5, 1, 1440, 5);
        $maxTasks = self::boundedInt($raw['max_tasks_per_run'] ?? 20, 1, 200, 20);
        $cooldown = self::boundedInt($raw['user_cooldown_minutes'] ?? 60, 0, 525600, 60);
        $connectTimeout = self::boundedInt($raw['connect_timeout_seconds'] ?? 5, 1, 60, 5);
        $requestTimeout = self::boundedInt($raw['request_timeout_seconds'] ?? 30, 1, 300, 30);
        $retryBase = self::boundedInt($raw['retry_base_seconds'] ?? 30, 1, 3600, 30);
        $retryMax = self::boundedInt($raw['retry_max_seconds'] ?? 1800, $retryBase, 86400, max(1800, $retryBase));
        $ackBatch = self::boundedInt($raw['ack_batch_size'] ?? 100, 1, 100, 100);
        $retention = self::boundedInt($raw['retention_days'] ?? 30, 1, 3650, 30);

        return new self(
            baseUrl: $baseUrl,
            apiKey: $apiKey,
            mode: $mode,
            paused: self::toBool($raw['paused'] ?? false),
            pollMinutes: $pollMinutes,
            maxTasksPerRun: $maxTasks,
            userCooldownMinutes: $cooldown,
            connectTimeoutSeconds: $connectTimeout,
            requestTimeoutSeconds: $requestTimeout,
            retryBaseSeconds: $retryBase,
            retryMaxSeconds: $retryMax,
            ackBatchSize: $ackBatch,
            retentionDays: $retention,
            probeSubscriptionUrl: self::toBool($raw['probe_subscription_url'] ?? false),
            allowInsecureHttp: $allowInsecureHttp,
            error: $error,
        );
    }

    public function isActiveMode(): bool
    {
        return $this->mode === self::MODE_ROTATE_AND_ACK;
    }

    public function hasCredentials(): bool
    {
        return $this->error === null && $this->apiKey !== '';
    }

    public function configurationError(): ?string
    {
        if ($this->error !== null) {
            return $this->error;
        }
        if ($this->apiKey === '') {
            return '尚未配置 SubGate API Key';
        }

        return null;
    }

    public function instanceId(): string
    {
        return hash('sha256', "subgate-risk-rotation:v1\0" . $this->baseUrl);
    }

    private static function normalizeBaseUrl(string $value, bool $allowInsecureHttp = false): string
    {
        $value = trim($value);
        if ($value === '') {
            return '';
        }

        $value = rtrim($value, '/');
        $parts = parse_url($value);
        if (!is_array($parts)
            || !isset($parts['scheme'], $parts['host'])
            || !in_array(strtolower($parts['scheme']), ['http', 'https'], true)
            || $parts['host'] === ''
            || isset($parts['query'])
            || isset($parts['fragment'])
            || isset($parts['user'])
            || isset($parts['pass'])) {
            return '';
        }

        $scheme = strtolower($parts['scheme']);
        $host = strtolower(trim($parts['host'], '[]'));
        if ($scheme === 'http' && !$allowInsecureHttp && !self::isLoopbackHost($host)) {
            return '';
        }
        $port = isset($parts['port']) ? ':' . $parts['port'] : '';
        $path = $parts['path'] ?? '';

        return $scheme . '://' . $host . $port . rtrim($path, '/');
    }

    private static function isLoopbackHost(string $host): bool
    {
        if ($host === 'localhost' || $host === '::1') {
            return true;
        }

        return filter_var($host, FILTER_VALIDATE_IP) !== false
            && str_starts_with($host, '127.');
    }

    private static function boundedInt(mixed $value, int $min, int $max, int $default): int
    {
        if (is_int($value)) {
            $number = $value;
        } elseif (is_float($value) || (is_string($value) && is_numeric($value))) {
            $number = (int) $value;
        } else {
            return $default;
        }

        return max($min, min($max, $number));
    }

    private static function toBool(mixed $value): bool
    {
        $parsed = filter_var($value, FILTER_VALIDATE_BOOLEAN, FILTER_NULL_ON_FAILURE);

        return $parsed ?? false;
    }
}

<?php

namespace GuzzleHttp\Exception {
    class GuzzleException extends \Exception {}
    class ConnectException extends GuzzleException {}
}

namespace GuzzleHttp {
    interface ClientInterface
    {
        public function request(string $method, $uri, array $options = []);
    }
}

namespace {
    use GuzzleHttp\ClientInterface;
    use Plugin\SubgateRiskRotation\Exceptions\SubgateClientException;
    use Plugin\SubgateRiskRotation\Services\RiskConfig;
    use Plugin\SubgateRiskRotation\Services\SubgateClient;

    require __DIR__ . '/../SubgateRiskRotation/Exceptions/SubgateClientException.php';
    require __DIR__ . '/../SubgateRiskRotation/Services/RiskConfig.php';
    require __DIR__ . '/../SubgateRiskRotation/Services/SubgateClient.php';

    final class FakeBody
    {
        private int $offset = 0;
        public function __construct(private readonly string $body) {}
        public function getSize(): int { return strlen($this->body); }
        public function eof(): bool { return $this->offset >= strlen($this->body); }
        public function read(int $length): string
        {
            $chunk = substr($this->body, $this->offset, $length);
            $this->offset += strlen($chunk);
            return $chunk;
        }
        public function close(): void {}
    }

    final class FakeResponse
    {
        public function __construct(private readonly string $body, private readonly int $status = 200) {}
        public function getStatusCode(): int { return $this->status; }
        public function getBody(): FakeBody { return new FakeBody($this->body); }
    }

    final class FakeClient implements ClientInterface
    {
        public array $uris = [];
        public function __construct(private array $responses) {}
        public function request(string $method, $uri, array $options = []): FakeResponse
        {
            $this->uris[] = $uri;
            $response = array_shift($this->responses);
            if (!$response instanceof FakeResponse) {
                throw new \RuntimeException('unexpected request');
            }
            return $response;
        }
    }

    function check(bool $condition, string $message): void
    {
        if (!$condition) {
            fwrite(STDERR, "FAIL: {$message}\n");
            exit(1);
        }
    }

    function riskToken(string $token): array
    {
        return [
            'token' => $token,
            'city_count' => 5,
            'province_count' => 3,
            'effective_city_count' => 5,
            'effective_province_count' => 3,
            'effective_cities' => ['广东省 深圳市'],
            'effective_provinces' => ['广东'],
            'changes' => 4,
            'province_changes' => 2,
            'cities' => ['广东省 深圳市'],
            'provinces' => ['广东'],
            'ips' => 5,
            'reqs' => 10,
            'first_ts' => '2027-01-01T00:00:00Z',
            'last_ts' => '2027-01-01T01:00:00Z',
        ];
    }

    function riskResponse(array $tokens, ?string $nextCursor = null, mixed $riskGeoReady = true): string
    {
        return json_encode([
            'window_min' => 1440,
            'min_cities' => 5,
            'min_provinces' => 3,
            'min_city_reqs' => 2,
            'min_city_span_min' => 10,
            'geo_loaded' => true,
            'risk_geo_ready' => $riskGeoReady,
            'generated_at' => '2027-01-01T01:00:00Z',
            'tokens' => $tokens,
            'next_cursor' => $nextCursor,
        ], JSON_THROW_ON_ERROR);
    }

    $remoteHttp = RiskConfig::fromArray([
        'subgate_base_url' => 'http://subgate.example.com/abc',
        'subgate_api_key' => 'k',
    ]);
    check($remoteHttp->configurationError() !== null, 'remote plaintext HTTP must be rejected by default');

    $remoteHttpAllowed = RiskConfig::fromArray([
        'subgate_base_url' => 'http://subgate.example.com/abc',
        'subgate_api_key' => 'k',
        'allow_insecure_http' => true,
    ]);
    check($remoteHttpAllowed->configurationError() === null, 'explicit insecure HTTP opt-in should work');

    $loopbackHttp = RiskConfig::fromArray([
        'subgate_base_url' => 'http://127.0.0.1:18081/abc',
        'subgate_api_key' => 'k',
    ]);
    check($loopbackHttp->configurationError() === null, 'loopback HTTP should remain supported');

    $ipv6Loopback = RiskConfig::fromArray([
        'subgate_base_url' => 'http://[::1]:18081/abc/',
        'subgate_api_key' => 'k',
    ]);
    check(
        $ipv6Loopback->configurationError() === null && $ipv6Loopback->baseUrl === 'http://[::1]:18081/abc',
        'IPv6 loopback HTTP should preserve brackets and normalize the path'
    );

    $ipv6Https = RiskConfig::fromArray([
        'subgate_base_url' => 'https://[2001:DB8::1]:8443/subgate/',
        'subgate_api_key' => 'k',
    ]);
    check(
        $ipv6Https->configurationError() === null && $ipv6Https->baseUrl === 'https://[2001:db8::1]:8443/subgate',
        'IPv6 HTTPS URL should preserve brackets while lowercasing the host'
    );

    $https = RiskConfig::fromArray([
        'subgate_base_url' => 'https://admin.example.com/abc/',
        'subgate_api_key' => 'k',
    ]);
    check($https->configurationError() === null && !str_ends_with($https->baseUrl, '/'), 'HTTPS URL normalization');

    $fake = new FakeClient([
        new FakeResponse(riskResponse([riskToken('token-one')], '1')),
        new FakeResponse(riskResponse([riskToken('token-two')], null)),
    ]);
    $report = (new SubgateClient($https, $fake))->fetchRisks();
    check(count($report['tokens']) === 2, 'two risk pages should be merged');
    check(count($fake->uris) === 2 && str_contains($fake->uris[1], 'cursor=1'), 'pagination cursor should be followed');
    check($report['next_cursor'] === null && $report['total'] === 2, 'merged pagination metadata');

    $badGeo = new FakeClient([new FakeResponse(riskResponse([], null, 'yes'))]);
    $threw = false;
    try {
        (new SubgateClient($https, $badGeo))->fetchRisks();
    } catch (SubgateClientException) {
        $threw = true;
    }
    check($threw, 'risk_geo_ready must be boolean');

    echo "plugin tests OK\n";
}


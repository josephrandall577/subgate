<?php

namespace Plugin\SubgateRiskRotation\Services;

use App\Utils\Helper;
use GuzzleHttp\Client;
use GuzzleHttp\ClientInterface;
use GuzzleHttp\Exception\GuzzleException;
use Plugin\SubgateRiskRotation\Exceptions\SubscriptionProbeException;
use Throwable;

class SubscriptionProbe
{
    private const MAX_BODY_BYTES = 65536;

    private ClientInterface $http;

    public function __construct(
        private readonly RiskConfig $config,
        ?ClientInterface $http = null,
    ) {
        $this->http = $http ?? new Client();
    }

    public function verifyInvalid(string $oldToken): void
    {
        if (!$this->config->probeSubscriptionUrl) {
            return;
        }

        try {
            $url = Helper::getSubscribeUrl($oldToken);
        } catch (Throwable) {
            throw new SubscriptionProbeException('无法生成用于验证的订阅链接');
        }

        $parts = parse_url($url);
        if (!is_array($parts) || !isset($parts['scheme'], $parts['host'])
            || !in_array(strtolower($parts['scheme']), ['http', 'https'], true)) {
            throw new SubscriptionProbeException('XBoard 订阅链接不是有效的 HTTP(S) 地址');
        }

        try {
            $response = $this->http->request('GET', $url, [
                'headers' => [
                    'Accept' => 'application/json, text/plain, */*',
                    'User-Agent' => 'XBoard-Subgate-Risk-Verifier/1.0',
                ],
                'connect_timeout' => $this->config->connectTimeoutSeconds,
                'timeout' => $this->config->requestTimeoutSeconds,
                'allow_redirects' => false,
                'http_errors' => false,
                'stream' => true,
                'decode_content' => true,
            ]);
        } catch (GuzzleException) {
            throw new SubscriptionProbeException('无法连接 XBoard 订阅入口进行失效验证');
        } catch (Throwable) {
            throw new SubscriptionProbeException('XBoard 订阅入口验证请求失败');
        }

        $status = $response->getStatusCode();
        $stream = $response->getBody();
        try {
            if ($status === 200) {
                throw new SubscriptionProbeException('旧 Token 仍可通过订阅入口访问（可能存在 HTTP/CDN 缓存）');
            }
            if ($status !== 403) {
                throw new SubscriptionProbeException("订阅入口验证返回异常状态（HTTP {$status}）");
            }

            $size = $stream->getSize();
            if ($size !== null && $size > self::MAX_BODY_BYTES) {
                throw new SubscriptionProbeException('订阅入口错误响应过大，无法确认旧 Token 已失效');
            }
            $body = '';
            while (!$stream->eof() && strlen($body) <= self::MAX_BODY_BYTES) {
                $chunk = $stream->read(min(8192, self::MAX_BODY_BYTES + 1 - strlen($body)));
                if ($chunk === '') {
                    break;
                }
                $body .= $chunk;
            }
            if (strlen($body) > self::MAX_BODY_BYTES) {
                throw new SubscriptionProbeException('订阅入口错误响应过大，无法确认旧 Token 已失效');
            }
            if (!str_contains($body, 'token is error')) {
                throw new SubscriptionProbeException('订阅入口返回 403，但无法确认是旧 Token 失效');
            }
        } finally {
            try {
                $stream->close();
            } catch (Throwable) {
                // 响应已读取，关闭异常不影响验证结果。
            }
        }
    }
}

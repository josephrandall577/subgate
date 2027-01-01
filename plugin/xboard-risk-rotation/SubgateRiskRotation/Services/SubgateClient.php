<?php
namespace Plugin\SubgateRiskRotation\Services;
use DateTimeImmutable;
use GuzzleHttp\Client;
use GuzzleHttp\ClientInterface;
use GuzzleHttp\Exception\ConnectException;
use GuzzleHttp\Exception\GuzzleException;
use JsonException;
use Plugin\SubgateRiskRotation\Exceptions\SubgateClientException;
use Throwable;
class SubgateClient { private const MAX_RESPONSE_BYTES = 10 * 1024 * 1024; private ClientInterface $http;
public function __construct(private readonly RiskConfig $config, ?ClientInterface $http = null) { $this->http = $http ?? new Client(); } public function fetchRisks(): array {
$all = null; $cursor = null; $seen = []; for ($page = 0; $page < 100; $page++) { $path = '/api/risky?limit=200' . ($cursor !== null && $cursor !== '' ? '&cursor=' . rawurlencode($cursor) : '');
$part = $this->validateRiskResponse($this->requestJson('GET', $path)); $all = $all === null ? $part : array_merge($all, ['tokens' => array_merge($all['tokens'], $part['tokens'])]);
$cursor = $part['next_cursor']; if ($cursor === null || $cursor === '') { $all['total'] = count($all['tokens']); $all['next_cursor'] = null; return $all; }
if (isset($seen[$cursor])) throw new SubgateClientException('SubGate 风险分页游标重复，已停止以避免死循环'); $seen[$cursor] = true; } throw new SubgateClientException('SubGate 风险分页超过 100 页安全上限'); }
public function ack(array $tokens): int { $tokens = array_values(array_filter($tokens, static fn ($token) => is_string($token) && $token !== ''));
if ($tokens === []) throw new SubgateClientException('ack Token 列表不能为空'); $decoded = $this->requestJson('POST', '/api/risky/ack', ['tokens' => $tokens]);
if (!array_key_exists('acked', $decoded) || !is_int($decoded['acked']) || $decoded['acked'] < 0) { throw new SubgateClientException('SubGate ack 响应格式不符：acked 必须是非负整数'); } return $decoded['acked']; }
private function requestJson(string $method, string $path, ?array $json = null): array { $options = [
'headers' => ['Authorization' => 'Bearer ' . $this->config->apiKey, 'Accept' => 'application/json', 'User-Agent' => 'XBoard-Subgate-Risk-Rotation/1.4'],
'connect_timeout' => $this->config->connectTimeoutSeconds, 'timeout' => $this->config->requestTimeoutSeconds,
'allow_redirects' => false, 'http_errors' => false, 'stream' => true, 'decode_content' => true, ]; if ($json !== null) $options['json'] = $json;
try { $response = $this->http->request($method, $this->config->baseUrl . $path, $options); } catch (ConnectException) { throw new SubgateClientException('连接 SubGate 超时或失败'); }
catch (GuzzleException) { throw new SubgateClientException('请求 SubGate 失败（网络异常）'); } catch (Throwable) { throw new SubgateClientException('请求 SubGate 失败'); }
$status = $response->getStatusCode(); $stream = $response->getBody(); if ($status !== 200) { $this->closeQuietly($stream); throw new SubgateClientException(match (true) {
$status === 400 => 'SubGate 拒绝了请求参数（HTTP 400）', $status === 401 => 'SubGate API Key 无效或已更换（HTTP 401）', $status >= 300 && $status < 400 => "SubGate 返回了重定向（HTTP {$status}），已拒绝跟随",
$status >= 500 => "SubGate 暂不可用（HTTP {$status}）", default => "SubGate 返回异常状态（HTTP {$status}）", }); } try { $body = $this->readLimited($stream, self::MAX_RESPONSE_BYTES); }
catch (SubgateClientException $e) { throw $e; } catch (Throwable) { throw new SubgateClientException('读取 SubGate 响应失败'); } finally { $this->closeQuietly($stream); }
try { $decoded = json_decode($body, true, 64, JSON_THROW_ON_ERROR); } catch (JsonException) { throw new SubgateClientException('SubGate 返回了非 JSON 响应'); }
if (!is_array($decoded)) throw new SubgateClientException('SubGate 响应必须是 JSON 对象'); return $decoded; }
private function closeQuietly(object $stream): void { try { $stream->close(); } catch (Throwable) {} } private function readLimited($stream, int $limit): string {
if (($size = $stream->getSize()) !== null && $size > $limit) throw new SubgateClientException('SubGate 响应体超过安全上限'); $body = ''; while (!$stream->eof() && strlen($body) <= $limit) {
$chunk = $stream->read(min(65536, $limit + 1 - strlen($body))); if ($chunk === '') break; $body .= $chunk; } if (strlen($body) > $limit) throw new SubgateClientException('SubGate 响应体超过安全上限');
return $body; } private function validateRiskResponse(array $data): array { $ints = ['window_min', 'min_cities', 'min_provinces', 'min_city_reqs', 'min_city_span_min'];
foreach (array_merge($ints, ['geo_loaded', 'generated_at', 'tokens']) as $key) if (!array_key_exists($key, $data)) $this->invalid("字段 {$key} 缺失"); $meta = [];
foreach ($ints as $key) $meta[$key] = $this->nonNegativeInt($data, $key); if (!is_bool($data['geo_loaded'])) $this->invalid('字段 geo_loaded 类型错误');
$meta['geo_loaded'] = $data['geo_loaded']; $meta['generated_at'] = $this->rfc3339($data['generated_at'], 'generated_at'); $meta['risk_geo_ready'] = null;
if (array_key_exists('risk_geo_ready', $data)) { if (!is_bool($data['risk_geo_ready'])) $this->invalid('字段 risk_geo_ready 类型错误'); $meta['risk_geo_ready'] = $data['risk_geo_ready']; } $next = null;
if (array_key_exists('next_cursor', $data) && $data['next_cursor'] !== null) { if (!is_string($data['next_cursor'])) $this->invalid('字段 next_cursor 必须是字符串或 null'); $next = $data['next_cursor']; }
if (!is_array($data['tokens']) || !array_is_list($data['tokens'])) $this->invalid('字段 tokens 必须是数组'); $tokens = []; foreach ($data['tokens'] as $index => $item) {
if (!is_array($item)) $this->invalid("tokens[{$index}] 必须是对象"); $prefix = "tokens[{$index}]";
foreach (['token', 'city_count', 'province_count', 'effective_city_count', 'effective_province_count', 'effective_cities', 'effective_provinces', 'changes', 'province_changes', 'cities', 'provinces', 'ips', 'reqs', 'first_ts', 'last_ts'] as $key) {
if (!array_key_exists($key, $item)) $this->invalid("{$prefix}.{$key} 缺失"); } if (!is_string($item['token']) || trim($item['token']) === '') $this->invalid("{$prefix}.token 必须是非空字符串"); $tokens[] = [
'token' => $item['token'], 'city_count' => $this->nonNegativeInt($item, 'city_count', $prefix), 'province_count' => $this->nonNegativeInt($item, 'province_count', $prefix),
'effective_city_count' => $this->nonNegativeInt($item, 'effective_city_count', $prefix), 'effective_province_count' => $this->nonNegativeInt($item, 'effective_province_count', $prefix),
'effective_cities' => $this->stringList($item['effective_cities'], "{$prefix}.effective_cities"),
'effective_provinces' => $this->stringList($item['effective_provinces'], "{$prefix}.effective_provinces"),
'changes' => $this->nonNegativeInt($item, 'changes', $prefix), 'province_changes' => $this->nonNegativeInt($item, 'province_changes', $prefix),
'cities' => $this->stringList($item['cities'], "{$prefix}.cities"), 'provinces' => $this->stringList($item['provinces'], "{$prefix}.provinces"),
'ips' => $this->nonNegativeInt($item, 'ips', $prefix), 'reqs' => $this->nonNegativeInt($item, 'reqs', $prefix),
'first_ts' => $this->rfc3339($item['first_ts'], "{$prefix}.first_ts"), 'last_ts' => $this->rfc3339($item['last_ts'], "{$prefix}.last_ts"), ]; }
return $meta + ['next_cursor' => $next, 'tokens' => $tokens]; } private function nonNegativeInt(array $data, string $key, string $prefix = ''): int {
$path = $prefix === '' ? $key : "{$prefix}.{$key}"; if (!array_key_exists($key, $data) || !is_int($data[$key]) || $data[$key] < 0) $this->invalid("{$path} 必须是非负整数"); return $data[$key]; }
private function stringList(mixed $value, string $path): array { if (!is_array($value) || !array_is_list($value)) $this->invalid("{$path} 必须是字符串数组");
foreach ($value as $item) if (!is_string($item)) $this->invalid("{$path} 必须是字符串数组"); return $value; } private function rfc3339(mixed $value, string $path): string {
if (!is_string($value) || !preg_match('/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/', $value)) $this->invalid("{$path} 必须是 RFC3339 时间字符串");
try { new DateTimeImmutable($value); } catch (Throwable) { $this->invalid("{$path} 不是合法时间"); } $errors = DateTimeImmutable::getLastErrors();
if (is_array($errors) && ($errors['warning_count'] > 0 || $errors['error_count'] > 0)) $this->invalid("{$path} 不是合法时间"); return $value; }
private function invalid(string $message): never { throw new SubgateClientException('SubGate 响应格式不符：' . $message); } }

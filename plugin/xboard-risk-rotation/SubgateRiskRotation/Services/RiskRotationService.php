<?php
namespace Plugin\SubgateRiskRotation\Services;
use App\Models\User;
use Carbon\Carbon;
use Illuminate\Contracts\Encryption\DecryptException;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Log;
use InvalidArgumentException;
use Plugin\SubgateRiskRotation\Exceptions\SubgateClientException;
use Plugin\SubgateRiskRotation\Exceptions\SubscriptionProbeException;
use Plugin\SubgateRiskRotation\Models\RiskMeta;
use Plugin\SubgateRiskRotation\Models\RiskTask;
use RuntimeException;
use Throwable;
class RiskRotationService { private const SORTABLE = [ 'id', 'user_id', 'status', 'rotation_note', 'risk_city_count', 'risk_effective_city_count',
'risk_province_count', 'risk_effective_province_count', 'risk_changes', 'risk_province_changes',
'risk_reqs', 'rotated_at', 'acked_at', 'next_attempt_at', 'attempt_count', 'last_error', 'risk_last_seen_at', ]; public function __construct( private readonly RiskConfig $config,
private ?SubgateClient $client = null, private ?TaskSecretStore $secrets = null, private ?CacheInvalidator $cacheInvalidator = null, private ?SecureTokenGenerator $tokenGenerator = null,
private ?SubscriptionProbe $subscriptionProbe = null, ) { $this->client ??= new SubgateClient($config); $this->secrets ??= new TaskSecretStore(); $this->cacheInvalidator ??= new CacheInvalidator();
$this->tokenGenerator ??= new SecureTokenGenerator(); $this->subscriptionProbe ??= new SubscriptionProbe($config); } public function run(bool $force = false): array { $stats = self::emptyRunStats();
if (($error = $this->config->configurationError()) !== null) { $stats['outcome'] = 'config_error'; $stats['error'] = $error; return $stats; } if ($this->config->paused) { $stats['outcome'] = 'paused'; return $stats; }
$ttl = max(600, min(7200, ($this->config->requestTimeoutSeconds + $this->config->connectTimeoutSeconds) * ($this->config->maxTasksPerRun + 2) + 120)); try {
$lock = Cache::lock('subgate_risk_rotation:run:' . $this->config->instanceId(), $ttl); if (!$lock->get()) { $stats['outcome'] = 'locked'; return $stats; } } catch (Throwable $e) {
Log::error('SubGate 风险任务无法获取分布式锁', ['exception' => $e::class]); $stats['outcome'] = 'lock_error'; $stats['error'] = '无法获取分布式任务锁（' . class_basename($e) . '）'; return $stats; } try {
$this->secrets->ensureFingerprintKey(); } catch (Throwable $e) { $this->releaseLock($lock); Log::error('SubGate 风险任务加密密钥初始化失败', ['exception' => $e::class]);
$stats['outcome'] = 'storage_error'; $stats['error'] = '初始化任务加密密钥失败（' . class_basename($e) . '）'; return $stats; } try { $this->recoverRotatedTasks($stats, $this->config->maxTasksPerRun);
$active = $this->config->isActiveMode(); if ($active) $this->ackReadyTasks($stats); $budget = $this->config->maxTasksPerRun; if ($active) $budget -= $this->processPendingTasks($stats, $budget);
if ($force || $this->isPollDue()) { $report = $this->fetchRiskReport($stats); if ($report !== null) { $this->upsertReportTasks($report['tokens'], $stats);
if ($active && $budget > 0) $this->processPendingTasks($stats, $budget); } } if ($active) $this->ackReadyTasks($stats); $stats['cleanup_deleted'] = $this->cleanup(); return $stats;
} catch (Throwable $e) { $stats['outcome'] = 'unexpected_error'; $stats['errors']++; $stats['error'] = '执行任务时出现内部异常（' . class_basename($e) . '）';
Log::error('SubGate 风险 Token 任务出现内部异常', ['exception' => $e::class]); return $stats; } finally { $this->releaseLock($lock); } } public function status(): array {
$instance = $this->config->instanceId(); $counts = array_fill_keys(RiskTask::STATUSES, 0);
foreach (RiskTask::query()->where('instance_id', $instance)->selectRaw('status, COUNT(*) AS total')->groupBy('status')->get() as $row) {
if (isset($counts[$row->status])) $counts[$row->status] = (int) $row->total; } $other = RiskTask::query()->where('instance_id', '!=', $instance)
->whereIn('status', [RiskTask::STATUS_PENDING, RiskTask::STATUS_ROTATED, RiskTask::STATUS_READY_TO_ACK, RiskTask::STATUS_BLOCKED])->count(); return [
'configured' => $this->config->configurationError() === null, 'api_key_configured' => $this->config->apiKey !== '',
'base_url_configured' => $this->config->baseUrl !== '', 'configuration_error' => $this->config->configurationError(),
'mode' => $this->config->mode, 'paused' => $this->config->paused, 'poll_minutes' => $this->config->pollMinutes,
'max_tasks_per_run' => $this->config->maxTasksPerRun, 'user_cooldown_minutes' => $this->config->userCooldownMinutes,
'counts' => $counts, 'last_poll_at' => $this->formatTimestamp($this->metaInt('last_poll_at')), 'next_poll_at' => $this->formatTimestamp($this->metaInt('next_poll_at')),
'last_poll_error' => $this->metaString('last_poll_error') ?: null, 'other_instance_unfinished' => $other, ]; } public function tasks(?string $status = null, int $limit = 100): array {
if ($status !== null && $status !== '' && !in_array($status, RiskTask::STATUSES, true)) { throw new InvalidArgumentException('无效的任务状态'); }
$query = RiskTask::query()->where('instance_id', $this->config->instanceId())->orderByDesc('id')->limit(max(1, min(500, $limit)));
if ($status !== null && $status !== '') $query->where('status', $status); return $query->get()->map(fn (RiskTask $task) => $this->serializeTask($task))->all(); }
public function taskPage(array $filters): array { $current = max(1, min(10000, (int) ($filters['current'] ?? 1))); $pageSize = max(1, min(200, (int) ($filters['pageSize'] ?? 20)));
$search = trim((string) ($filters['search'] ?? '')); $field = (string) ($filters['sort_field'] ?? 'id'); $column = in_array($field, self::SORTABLE, true) ? $field : 'id';
$order = strtolower((string) ($filters['sort_order'] ?? 'desc')) === 'asc' ? 'asc' : 'desc'; $query = RiskTask::query()->where('instance_id', $this->config->instanceId()); if ($search !== '') {
$pattern = '%' . $search . '%'; $query->where(function ($q) use ($pattern, $search): void {
$q->where('status', 'like', $pattern)->orWhere('rotation_note', 'like', $pattern)->orWhere('last_error', 'like', $pattern);
if (ctype_digit($search)) $q->orWhere('id', (int) $search)->orWhere('user_id', (int) $search); }); } $total = (clone $query)->count();
$tasks = $query->orderBy($column, $order)->orderBy('id', 'desc')->forPage($current, $pageSize)->get()->map(function (RiskTask $task): array { $row = $this->serializeTask($task);
foreach (['risk_first_seen_at', 'risk_last_seen_at', 'first_detected_at', 'last_detected_at', 'rotated_at', 'ready_to_ack_at', 'acked_at', 'next_attempt_at'] as $key) {
if (is_string($row[$key] ?? null)) $row[$key] = Carbon::parse($row[$key])->timestamp; } return $row; })->all();
return ['data' => $tasks, 'total' => $total, 'current' => $current, 'pageSize' => $pageSize]; } public function retryTask(int $id): array {
$task = RiskTask::query()->where('id', $id)->where('instance_id', $this->config->instanceId())->first(); if (!$task) throw new RuntimeException('任务不存在');
if ($task->status === RiskTask::STATUS_ACKED) throw new RuntimeException('已 ack 的任务不能重试');
if ($task->status === RiskTask::STATUS_OBSERVED && !$this->config->isActiveMode()) throw new RuntimeException('仅记录任务需要先切换到自动轮换模式');
if (in_array($task->status, [RiskTask::STATUS_OBSERVED, RiskTask::STATUS_BLOCKED], true)) $task->status = RiskTask::STATUS_PENDING;
$task->forceFill(['next_attempt_at' => now(), 'attempt_count' => 0, 'last_error' => null])->save(); return $this->serializeTask($task->fresh()); } public function cleanup(): int {
$cutoff = now()->subDays($this->config->retentionDays)->timestamp;
$acked = RiskTask::query()->where('instance_id', $this->config->instanceId())->where('status', RiskTask::STATUS_ACKED)->where('acked_at', '<', $cutoff)->delete();
$observed = RiskTask::query()->where('instance_id', $this->config->instanceId())->where('status', RiskTask::STATUS_OBSERVED)->where('last_detected_at', '<', $cutoff)->delete();
return $acked + $observed; } private function dueTasks(array $statuses, int $limit) { $now = now()->timestamp;
return RiskTask::query()->where('instance_id', $this->config->instanceId())->whereIn('status', $statuses) ->where(fn ($q) => $q->whereNull('next_attempt_at')->orWhere('next_attempt_at', '<=', $now))
->orderBy('next_attempt_at')->orderBy('id')->limit($limit)->get(); } private function recoverRotatedTasks(array &$stats, int $limit): void {
foreach ($this->dueTasks([RiskTask::STATUS_ROTATED], $limit) as $task) $this->finalizeRotatedTask($task->id, $stats); } private function processPendingTasks(array &$stats, int $limit): int {
if ($limit <= 0) return 0; $processed = 0; foreach ($this->dueTasks([RiskTask::STATUS_PENDING], $limit) as $task) { $processed++; try { $result = $this->rotatePendingTask($task->id);
} catch (Throwable $e) { $this->recordTaskFailure($task->id, $this->safeError($e, '轮换任务执行失败')); $stats['errors']++; continue; } $outcome = $result['outcome']; if ($outcome === 'skip') continue;
if ($outcome === 'deferred') { $stats['deferred']++; continue; } if ($outcome === 'blocked') { $stats['blocked']++; $stats['errors']++; continue; } if ($outcome === 'rotated') {
$stats[($result['note'] ?? '') === 'already_absent' ? 'already_absent' : 'rotated']++;
Log::info('SubGate 风险任务已完成 Token 轮换阶段', ['task_id' => $task->id, 'user_id' => $result['user_id'] ?? null, 'rotation_note' => $result['note'] ?? null]); $this->finalizeRotatedTask($task->id, $stats); }
} return $processed; } private function markRotated(RiskTask $task, Carbon $now, string $note, ?int $userId = null, ?string $fingerprint = null): array {
$fields = ['status' => RiskTask::STATUS_ROTATED, 'rotated_at' => $now, 'ready_to_ack_at' => null, 'next_attempt_at' => $now, 'attempt_count' => 0, 'last_error' => null, 'rotation_note' => $note];
if ($userId !== null) $fields['user_id'] = $userId; if ($fingerprint !== null) $fields['new_token_fingerprint'] = $fingerprint; $task->forceFill($fields)->save();
return ['outcome' => 'rotated', 'user_id' => $userId ?? $task->user_id, 'note' => $note]; } private function stopTask(RiskTask $task, string $reason): array {
$task->forceFill(['status' => RiskTask::STATUS_BLOCKED, 'next_attempt_at' => null, 'attempt_count' => $task->attempt_count + 1, 'last_error' => $reason])->save();
return ['outcome' => 'blocked', 'reason' => $reason]; } private function rotatePendingTask(int $taskId): array {
$result = DB::transaction(function () use ($taskId): array { $task = RiskTask::query()->whereKey($taskId)->lockForUpdate()->first();
if (!$task || $task->status !== RiskTask::STATUS_PENDING) return ['outcome' => 'skip']; $now = now();
if ($task->next_attempt_at && $task->next_attempt_at->timestamp > $now->timestamp) return ['outcome' => 'skip']; try { $oldToken = $this->secrets->decryptToken((string) $task->old_token_encrypted);
} catch (Throwable) { return $this->stopTask($task, '无法解密持久化旧 Token，任务已停止'); } $matches = User::query()->where('token', $oldToken)->lockForUpdate()->get()
->filter(fn (User $user) => $user->getRawOriginal('token') === $oldToken)->values(); if ($matches->count() > 1) return $this->stopTask($task, '旧 Token 匹配到多个用户，已停止并等待人工处理');
if ($matches->isEmpty()) return $this->markRotated($task, $now, 'already_absent'); $user = $matches->first(); if ($this->config->userCooldownMinutes > 0) {
$last = RiskTask::query()->where('instance_id', $this->config->instanceId())->where('user_id', $user->id)->where('id', '!=', $task->id)
->whereIn('status', [RiskTask::STATUS_ROTATED, RiskTask::STATUS_READY_TO_ACK, RiskTask::STATUS_ACKED])
->whereNotNull('rotated_at')->where('rotated_at', '>', $now->copy()->subMinutes($this->config->userCooldownMinutes)->timestamp) ->orderByDesc('rotated_at')->first(); if ($last) {
$until = $last->rotated_at->copy()->addMinutes($this->config->userCooldownMinutes); if ($until->timestamp > $now->timestamp) {
$task->forceFill(['user_id' => $user->id, 'next_attempt_at' => $until, 'attempt_count' => 0, 'last_error' => '用户轮换冷却中'])->save(); return ['outcome' => 'deferred', 'user_id' => $user->id]; } } }
$newToken = $this->tokenGenerator->generateUnique($oldToken);
$affected = DB::table('v2_user')->where('id', $user->id)->where('token', $oldToken)->update(['token' => $newToken, 'updated_at' => $now->timestamp]); if ($affected !== 1) {
if (DB::table('v2_user')->where('token', $oldToken)->exists()) throw new RuntimeException('条件更新未命中，旧 Token 仍存在'); return $this->markRotated($task, $now, 'already_absent', $user->id); }
return $this->markRotated($task, $now, 'rotated', $user->id, $this->secrets->fingerprint($this->config->instanceId(), $newToken)); }, 3); if ($result['outcome'] === 'blocked') { $this->logBlockedTask($taskId, $result['reason']); } return $result; }
private function finalizeRotatedTask(int $taskId, array &$stats): void { $task = RiskTask::query()->whereKey($taskId)->first(); if (!$task || $task->status !== RiskTask::STATUS_ROTATED) return; try {
$oldToken = $this->secrets->decryptToken((string) $task->old_token_encrypted); } catch (Throwable) { $this->blockTask($task, '无法解密持久化旧 Token，无法确认失效'); $stats['blocked']++; $stats['errors']++; return;
} try { $this->cacheInvalidator->forgetForToken($oldToken); } catch (Throwable $e) { $this->recordTaskFailure($task->id, '清理订阅缓存失败（' . class_basename($e) . '）'); $stats['errors']++; return; } try {
$stillExists = User::query()->where('token', $oldToken)->get(['id', 'token'])->contains(fn (User $user) => $user->getRawOriginal('token') === $oldToken); } catch (Throwable $e) {
$this->recordTaskFailure($task->id, '无法复核旧 Token 是否已移除（' . class_basename($e) . '）'); $stats['errors']++; return; } if ($stillExists) {
$this->recordTaskFailure($task->id, '旧 Token 仍存在于 XBoard，任务不会再次轮换，等待人工处理'); $stats['errors']++; return; } try { $this->subscriptionProbe->verifyInvalid($oldToken);
} catch (SubscriptionProbeException $e) { $this->recordTaskFailure($task->id, $e->getMessage()); $stats['errors']++; return; } catch (Throwable $e) {
$this->recordTaskFailure($task->id, '订阅入口失效验证失败（' . class_basename($e) . '）'); $stats['errors']++; return; } $now = now()->timestamp;
$updated = RiskTask::query()->whereKey($task->id)->where('status', RiskTask::STATUS_ROTATED)->update([ 'status' => RiskTask::STATUS_READY_TO_ACK, 'ready_to_ack_at' => $now, 'next_attempt_at' => $now,
'attempt_count' => 0, 'last_error' => null, 'updated_at' => $now, ]); if ($updated === 1) { $stats['ready_to_ack']++;
Log::info('SubGate 风险任务已确认旧 Token 失效，等待 ack', ['task_id' => $task->id, 'user_id' => $task->user_id]); } } private function ackReadyTasks(array &$stats): void {
$tasks = $this->dueTasks([RiskTask::STATUS_READY_TO_ACK], $this->config->ackBatchSize); if ($tasks->isEmpty()) return; $byToken = []; foreach ($tasks as $task) { try {
$byToken[$this->secrets->decryptToken((string) $task->old_token_encrypted)][] = $task; } catch (Throwable) { $this->blockTask($task, '无法解密待 ack 的旧 Token，任务已停止'); $stats['blocked']++;
$stats['errors']++; } } if ($byToken === []) return; try { $reportedNew = $this->client->ack(array_keys($byToken)); } catch (Throwable $e) { $error = $this->safeError($e, 'SubGate ack 请求失败');
foreach ($byToken as $list) foreach ($list as $task) $this->recordTaskFailure($task->id, $error); $stats['errors']++; return; } $ids = []; $now = now()->timestamp; foreach ($byToken as $list) {
foreach ($list as $task) { $updated = RiskTask::query()->whereKey($task->id)->where('status', RiskTask::STATUS_READY_TO_ACK)->update([
'status' => RiskTask::STATUS_ACKED, 'acked_at' => $now, 'next_attempt_at' => null, 'attempt_count' => 0, 'last_error' => null, 'old_token_encrypted' => null, 'updated_at' => $now, ]);
if ($updated === 1) $ids[] = $task->id; } } $stats['acked'] += count($ids); $stats['ack_reported_new'] += $reportedNew;
Log::info('SubGate 风险任务已 ack', ['task_ids' => $ids, 'reported_new' => $reportedNew]); } private function fetchRiskReport(array &$stats): ?array { try { $report = $this->client->fetchRisks();
} catch (Throwable $e) { $attempt = $this->metaInt('poll_attempt_count') + 1; $error = $this->safeError($e, '获取风险列表失败'); $this->metaSet('poll_attempt_count', (string) $attempt);
$this->metaSet('last_poll_error', $error); $this->metaSet('next_poll_at', (string) now()->addSeconds($this->retryDelay($attempt))->timestamp); $stats['errors']++;
Log::warning('SubGate 风险列表获取失败', ['attempt' => $attempt, 'error' => $error]); return null; } $now = now(); $this->metaSet('last_poll_at', (string) $now->timestamp);
$this->metaSet('poll_attempt_count', '0'); if (!($report['risk_geo_ready'] ?? $report['geo_loaded'])) { $error = 'SubGate 大陆城市 GeoIP 库未就绪，暂停接收新风险任务'; $this->metaSet('last_poll_error', $error);
$this->metaSet('next_poll_at', (string) $now->copy()->addMinutes($this->config->pollMinutes)->timestamp); $stats['geo_unavailable'] = true; Log::warning($error); return null; }
$this->metaSet('last_poll_error', ''); $this->metaSet('next_poll_at', (string) $now->copy()->addMinutes($this->config->pollMinutes)->timestamp); $stats['polled'] = true;
$stats['risk_tokens'] = count($report['tokens']); return $report; } private function upsertReportTasks(array $tokens, array &$stats): void { $now = now(); $active = $this->config->isActiveMode();
foreach ($tokens as $token) { $stats['risk_seen']++; $risk = [ 'risk_city_count' => $token['city_count'], 'risk_province_count' => $token['province_count'],
'risk_effective_city_count' => $token['effective_city_count'], 'risk_effective_province_count' => $token['effective_province_count'],
'risk_changes' => $token['changes'], 'risk_province_changes' => $token['province_changes'],
'risk_ips' => $token['ips'], 'risk_reqs' => $token['reqs'], 'risk_effective_cities' => $token['effective_cities'],
'risk_cities' => $token['cities'], 'risk_first_seen_at' => $this->parseTime($token['first_ts'], $now), 'risk_last_seen_at' => $this->parseTime($token['last_ts'], $now), 'last_detected_at' => $now, ];
$task = RiskTask::query()->firstOrCreate( ['instance_id' => $this->config->instanceId(), 'token_fingerprint' => $this->secrets->fingerprint($this->config->instanceId(), $token['token'])],
$risk + ['old_token_encrypted' => $this->secrets->encryptToken($token['token']), 'status' => $active ? RiskTask::STATUS_PENDING : RiskTask::STATUS_OBSERVED,
'first_detected_at' => $now, 'next_attempt_at' => $active ? $now : null] ); if ($task->wasRecentlyCreated) { $stats[$active ? 'pending_created' : 'observed']++; continue; } $task->fill($risk);
if ($task->status === RiskTask::STATUS_OBSERVED && $active) { $task->forceFill(['status' => RiskTask::STATUS_PENDING, 'next_attempt_at' => $now, 'attempt_count' => 0, 'last_error' => null]); }
if ($task->status === RiskTask::STATUS_PENDING && !$task->old_token_encrypted) $task->old_token_encrypted = $this->secrets->encryptToken($token['token']); $task->save(); } }
private function recordTaskFailure(int $taskId, string $error): void { $task = RiskTask::query()->whereKey($taskId)->first();
if (!$task || in_array($task->status, [RiskTask::STATUS_ACKED, RiskTask::STATUS_BLOCKED], true)) return; $attempt = $task->attempt_count + 1;
$task->forceFill(['attempt_count' => $attempt, 'last_error' => $error, 'next_attempt_at' => now()->addSeconds($this->retryDelay($attempt))])->save();
Log::warning('SubGate 风险任务处理失败', ['task_id' => $taskId, 'user_id' => $task->user_id, 'status' => $task->status, 'attempt' => $attempt, 'error' => $error]); }
private function blockTask(RiskTask $task, string $reason): void { $fresh = RiskTask::query()->whereKey($task->id)->first(); if (!$fresh || $fresh->status === RiskTask::STATUS_ACKED) return;
$fresh->forceFill(['status' => RiskTask::STATUS_BLOCKED, 'next_attempt_at' => null, 'attempt_count' => $fresh->attempt_count + 1, 'last_error' => $reason])->save();
$this->logBlockedTask($fresh->id, $reason, $fresh->user_id); } private function logBlockedTask(int $taskId, string $reason, ?int $userId = null): void {
Log::warning('SubGate 风险任务已停止并需要人工处理', ['task_id' => $taskId, 'user_id' => $userId, 'error' => $reason]); }
private function isPollDue(): bool { $next = $this->metaInt('next_poll_at'); return $next === 0 || now()->timestamp >= $next; } private function retryDelay(int $attempt): int {
$delay = min($this->config->retryMaxSeconds, $this->config->retryBaseSeconds * (2 ** min(20, max(0, $attempt - 1)))); $cap = min(300, intdiv($delay, 5));
return min($this->config->retryMaxSeconds, $delay + ($cap > 0 ? random_int(0, $cap) : 0)); } private function safeError(Throwable $e, string $fallback): string {
if ($e instanceof SubgateClientException || $e instanceof SubscriptionProbeException) return $e->getMessage(); if ($e instanceof DecryptException) return '任务敏感字段解密失败';
if ($e instanceof RuntimeException && str_starts_with($e->getMessage(), '无法生成唯一的订阅 Token')) return $e->getMessage(); return $fallback . '（' . class_basename($e) . '）'; }
private function parseTime(string $value, Carbon $fallback): Carbon { try { return Carbon::parse($value)->utc(); } catch (Throwable) { return $fallback->copy(); } }
private function metaGet(string $key): ?string { $value = RiskMeta::query()->where('instance_id', $this->config->instanceId())->where('key', $key)->value('value');
return $value === null ? null : (string) $value; } private function metaString(string $key): string { return $this->metaGet($key) ?? ''; }
private function metaInt(string $key): int { $v = $this->metaGet($key); return $v !== null && is_numeric($v) ? (int) $v : 0; } private function metaSet(string $key, string $value): void {
RiskMeta::query()->updateOrCreate(['instance_id' => $this->config->instanceId(), 'key' => $key], ['value' => $value]); } private function formatTimestamp(int $timestamp): ?string {
return $timestamp > 0 ? Carbon::createFromTimestamp($timestamp)->toIso8601String() : null; } private function serializeTask(RiskTask $task): array { return [
'id' => $task->id, 'token_fingerprint_prefix' => substr((string) $task->token_fingerprint, 0, 12), 'user_id' => $task->user_id, 'status' => $task->status, 'rotation_note' => $task->rotation_note,
'risk_city_count' => $task->risk_city_count, 'risk_effective_city_count' => $task->risk_effective_city_count,
'risk_province_count' => $task->risk_province_count, 'risk_effective_province_count' => $task->risk_effective_province_count,
'risk_changes' => $task->risk_changes, 'risk_province_changes' => $task->risk_province_changes, 'risk_ips' => $task->risk_ips, 'risk_reqs' => $task->risk_reqs,
'risk_effective_cities' => $task->risk_effective_cities ?? [], 'risk_cities' => $task->risk_cities ?? [],
'risk_first_seen_at' => $task->risk_first_seen_at?->toIso8601String(), 'risk_last_seen_at' => $task->risk_last_seen_at?->toIso8601String(),
'first_detected_at' => $task->first_detected_at->toIso8601String(), 'last_detected_at' => $task->last_detected_at->toIso8601String(),
'rotated_at' => $task->rotated_at?->toIso8601String(), 'ready_to_ack_at' => $task->ready_to_ack_at?->toIso8601String(),
'acked_at' => $task->acked_at?->toIso8601String(), 'next_attempt_at' => $task->next_attempt_at?->toIso8601String(), 'attempt_count' => $task->attempt_count, 'last_error' => $task->last_error, ]; }
private static function emptyRunStats(): array { return ['outcome' => 'completed', 'polled' => false, 'risk_seen' => 0, 'risk_tokens' => 0, 'observed' => 0, 'pending_created' => 0,
'rotated' => 0, 'already_absent' => 0, 'deferred' => 0, 'ready_to_ack' => 0, 'acked' => 0, 'ack_reported_new' => 0,
'blocked' => 0, 'errors' => 0, 'geo_unavailable' => false, 'cleanup_deleted' => 0, 'error' => null]; } private function releaseLock($lock): void { try { $lock->release(); } catch (Throwable) {} } }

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

class RiskRotationService
{
    private SubgateClient $client;
    private TaskSecretStore $secrets;
    private CacheInvalidator $cacheInvalidator;
    private SecureTokenGenerator $tokenGenerator;
    private SubscriptionProbe $subscriptionProbe;

    public function __construct(
        private readonly RiskConfig $config,
        ?SubgateClient $client = null,
        ?TaskSecretStore $secrets = null,
        ?CacheInvalidator $cacheInvalidator = null,
        ?SecureTokenGenerator $tokenGenerator = null,
        ?SubscriptionProbe $subscriptionProbe = null,
    ) {
        $this->client = $client ?? new SubgateClient($config);
        $this->secrets = $secrets ?? new TaskSecretStore();
        $this->cacheInvalidator = $cacheInvalidator ?? new CacheInvalidator();
        $this->tokenGenerator = $tokenGenerator ?? new SecureTokenGenerator();
        $this->subscriptionProbe = $subscriptionProbe ?? new SubscriptionProbe($config);
    }

    public function run(bool $force = false): array
    {
        $stats = self::emptyRunStats();

        if (($error = $this->config->configurationError()) !== null) {
            $stats['outcome'] = 'config_error';
            $stats['error'] = $error;

            return $stats;
        }
        if ($this->config->paused) {
            $stats['outcome'] = 'paused';

            return $stats;
        }

        $lockTtl = max(
            600,
            min(7200, ($this->config->requestTimeoutSeconds + $this->config->connectTimeoutSeconds) * ($this->config->maxTasksPerRun + 2) + 120)
        );
        try {
            $lock = Cache::lock('subgate_risk_rotation:run:' . $this->config->instanceId(), $lockTtl);
            if (!$lock->get()) {
                $stats['outcome'] = 'locked';

                return $stats;
            }
        } catch (Throwable $e) {
            $stats['outcome'] = 'lock_error';
            $stats['error'] = '无法获取分布式任务锁（' . class_basename($e) . '）';
            Log::error('SubGate 风险任务无法获取分布式锁', ['exception' => $e::class]);

            return $stats;
        }

        try {
            $this->secrets->ensureFingerprintKey();
        } catch (Throwable $e) {
            try {
                $lock->release();
            } catch (Throwable) {
                // 锁可能已过期。
            }
            $stats['outcome'] = 'storage_error';
            $stats['error'] = '初始化任务加密密钥失败（' . class_basename($e) . '）';
            Log::error('SubGate 风险任务加密密钥初始化失败', ['exception' => $e::class]);

            return $stats;
        }

        try {
            $this->recoverRotatedTasks($stats, $this->config->maxTasksPerRun);
            if ($this->config->isActiveMode()) {
                $this->ackReadyTasks($stats);
            }

            $pendingBudget = $this->config->maxTasksPerRun;
            if ($this->config->isActiveMode()) {
                $pendingBudget -= $this->processPendingTasks($stats, $pendingBudget);
            }

            if ($force || $this->isPollDue()) {
                $report = $this->fetchRiskReport($stats);
                if ($report !== null) {
                    $this->upsertReportTasks($report['tokens'], $stats);
                    if ($this->config->isActiveMode() && $pendingBudget > 0) {
                        $this->processPendingTasks($stats, $pendingBudget);
                    }
                }
            }

            if ($this->config->isActiveMode()) {
                $this->ackReadyTasks($stats);
            }
            $stats['cleanup_deleted'] = $this->cleanup();

            return $stats;
        } catch (Throwable $e) {
            $stats['outcome'] = 'unexpected_error';
            $stats['errors']++;
            $stats['error'] = '执行任务时出现内部异常（' . class_basename($e) . '）';
            Log::error('SubGate 风险 Token 任务出现内部异常', ['exception' => $e::class]);

            return $stats;
        } finally {
            try {
                $lock->release();
            } catch (Throwable) {
                // 锁可能已过期；任务状态与条件更新仍能阻止重复轮换。
            }
        }
    }

    public function status(): array
    {
        $error = $this->config->configurationError();
        $instanceId = $this->config->instanceId();

        $counts = array_fill_keys(RiskTask::STATUSES, 0);
        RiskTask::query()
            ->where('instance_id', $instanceId)
            ->selectRaw('status, COUNT(*) AS total')
            ->groupBy('status')
            ->get()
            ->each(function ($row) use (&$counts): void {
                if (isset($counts[$row->status])) {
                    $counts[$row->status] = (int) $row->total;
                }
            });

        $otherUnfinished = RiskTask::query()
            ->where('instance_id', '!=', $instanceId)
            ->whereIn('status', [
                RiskTask::STATUS_PENDING,
                RiskTask::STATUS_ROTATED,
                RiskTask::STATUS_READY_TO_ACK,
                RiskTask::STATUS_BLOCKED,
            ])
            ->count();

        return [
            'configured' => $error === null,
            'api_key_configured' => $this->config->apiKey !== '',
            'base_url_configured' => $this->config->baseUrl !== '',
            'configuration_error' => $error,
            'mode' => $this->config->mode,
            'paused' => $this->config->paused,
            'poll_minutes' => $this->config->pollMinutes,
            'max_tasks_per_run' => $this->config->maxTasksPerRun,
            'user_cooldown_minutes' => $this->config->userCooldownMinutes,
            'counts' => $counts,
            'last_poll_at' => $this->formatTimestamp($this->metaInt('last_poll_at')),
            'next_poll_at' => $this->formatTimestamp($this->metaInt('next_poll_at')),
            'last_poll_error' => $this->metaString('last_poll_error') ?: null,
            'other_instance_unfinished' => $otherUnfinished,
        ];
    }

    public function tasks(?string $status = null, int $limit = 100): array
    {
        if ($status !== null && $status !== '' && !in_array($status, RiskTask::STATUSES, true)) {
            throw new InvalidArgumentException('无效的任务状态');
        }

        $limit = max(1, min(500, $limit));
        $query = RiskTask::query()
            ->where('instance_id', $this->config->instanceId())
            ->orderByDesc('id')
            ->limit($limit);
        if ($status !== null && $status !== '') {
            $query->where('status', $status);
        }

        return $query->get()->map(fn (RiskTask $task) => $this->serializeTask($task))->all();
    }

    public function taskPage(array $filters): array
    {
        $current = max(1, min(10000, (int) ($filters['current'] ?? 1)));
        $pageSize = max(1, min(200, (int) ($filters['pageSize'] ?? 20)));
        $search = trim((string) ($filters['search'] ?? ''));
        $sortColumns = [
            'id' => 'id',
            'user_id' => 'user_id',
            'status' => 'status',
            'rotation_note' => 'rotation_note',
            'risk_city_count' => 'risk_city_count',
            'risk_effective_city_count' => 'risk_effective_city_count',
            'risk_province_count' => 'risk_province_count',
            'risk_effective_province_count' => 'risk_effective_province_count',
            'risk_changes' => 'risk_changes',
            'risk_province_changes' => 'risk_province_changes',
            'risk_reqs' => 'risk_reqs',
            'rotated_at' => 'rotated_at',
            'acked_at' => 'acked_at',
            'next_attempt_at' => 'next_attempt_at',
            'attempt_count' => 'attempt_count',
            'last_error' => 'last_error',
            'risk_last_seen_at' => 'risk_last_seen_at',
        ];
        $sortField = (string) ($filters['sort_field'] ?? 'id');
        $sortColumn = $sortColumns[$sortField] ?? 'id';
        $sortOrder = strtolower((string) ($filters['sort_order'] ?? 'desc')) === 'asc' ? 'asc' : 'desc';

        $query = RiskTask::query()->where('instance_id', $this->config->instanceId());
        if ($search !== '') {
            $pattern = '%' . $search . '%';
            $query->where(function ($nested) use ($pattern, $search): void {
                $nested->where('status', 'like', $pattern)
                    ->orWhere('rotation_note', 'like', $pattern)
                    ->orWhere('last_error', 'like', $pattern);
                if (ctype_digit($search)) {
                    $numeric = (int) $search;
                    $nested->orWhere('id', $numeric)->orWhere('user_id', $numeric);
                }
            });
        }

        $total = (clone $query)->count();
        $tasks = $query
            ->orderBy($sortColumn, $sortOrder)
            ->orderBy('id', 'desc')
            ->forPage($current, $pageSize)
            ->get()
            ->map(function (RiskTask $task): array {
                $row = $this->serializeTask($task);
                foreach ([
                    'risk_first_seen_at', 'risk_last_seen_at', 'first_detected_at',
                    'last_detected_at', 'rotated_at', 'ready_to_ack_at', 'acked_at',
                    'next_attempt_at',
                ] as $field) {
                    if (is_string($row[$field] ?? null)) {
                        $row[$field] = Carbon::parse($row[$field])->timestamp;
                    }
                }

                return $row;
            })
            ->all();

        return [
            'data' => $tasks,
            'total' => $total,
            'current' => $current,
            'pageSize' => $pageSize,
        ];
    }

    public function retryTask(int $id): array
    {
        $task = RiskTask::query()
            ->where('id', $id)
            ->where('instance_id', $this->config->instanceId())
            ->first();
        if (!$task) {
            throw new RuntimeException('任务不存在');
        }
        if ($task->status === RiskTask::STATUS_ACKED) {
            throw new RuntimeException('已 ack 的任务不能重试');
        }
        if ($task->status === RiskTask::STATUS_OBSERVED && !$this->config->isActiveMode()) {
            throw new RuntimeException('仅记录任务需要先切换到自动轮换模式');
        }

        $task->status = $task->status === RiskTask::STATUS_OBSERVED
            ? RiskTask::STATUS_PENDING
            : ($task->status === RiskTask::STATUS_BLOCKED ? RiskTask::STATUS_PENDING : $task->status);
        $task->next_attempt_at = now();
        $task->attempt_count = 0;
        $task->last_error = null;
        $task->save();

        return $this->serializeTask($task->fresh());
    }

    public function cleanup(): int
    {
        $cutoff = now()->subDays($this->config->retentionDays)->timestamp;

        $acked = RiskTask::query()
            ->where('instance_id', $this->config->instanceId())
            ->where('status', RiskTask::STATUS_ACKED)
            ->where('acked_at', '<', $cutoff)
            ->delete();
        $observed = RiskTask::query()
            ->where('instance_id', $this->config->instanceId())
            ->where('status', RiskTask::STATUS_OBSERVED)
            ->where('last_detected_at', '<', $cutoff)
            ->delete();

        return $acked + $observed;
    }

    private function recoverRotatedTasks(array &$stats, int $limit): void
    {
        $now = now()->timestamp;
        $tasks = RiskTask::query()
            ->where('instance_id', $this->config->instanceId())
            ->where('status', RiskTask::STATUS_ROTATED)
            ->where(function ($query) use ($now): void {
                $query->whereNull('next_attempt_at')->orWhere('next_attempt_at', '<=', $now);
            })
            ->orderBy('next_attempt_at')
            ->orderBy('id')
            ->limit($limit)
            ->get();

        foreach ($tasks as $task) {
            $this->finalizeRotatedTask($task->id, $stats);
        }
    }

    private function processPendingTasks(array &$stats, int $limit): int
    {
        if ($limit <= 0) {
            return 0;
        }

        $now = now()->timestamp;
        $tasks = RiskTask::query()
            ->where('instance_id', $this->config->instanceId())
            ->where('status', RiskTask::STATUS_PENDING)
            ->where(function ($query) use ($now): void {
                $query->whereNull('next_attempt_at')->orWhere('next_attempt_at', '<=', $now);
            })
            ->orderBy('next_attempt_at')
            ->orderBy('id')
            ->limit($limit)
            ->get();

        $processed = 0;
        foreach ($tasks as $task) {
            $processed++;
            try {
                $result = $this->rotatePendingTask($task->id);
            } catch (Throwable $e) {
                $this->recordTaskFailure($task->id, $this->safeError($e, '轮换任务执行失败'));
                $stats['errors']++;
                continue;
            }

            if ($result['outcome'] === 'skip') {
                continue;
            }
            if ($result['outcome'] === 'deferred') {
                $stats['deferred']++;
                continue;
            }
            if ($result['outcome'] === 'blocked') {
                $stats['blocked']++;
                $stats['errors']++;
                continue;
            }
            if ($result['outcome'] === 'rotated') {
                if (($result['note'] ?? '') === 'already_absent') {
                    $stats['already_absent']++;
                } else {
                    $stats['rotated']++;
                }
                Log::info('SubGate 风险任务已完成 Token 轮换阶段', [
                    'task_id' => $task->id,
                    'user_id' => $result['user_id'] ?? null,
                    'rotation_note' => $result['note'] ?? null,
                ]);
                $this->finalizeRotatedTask($task->id, $stats);
            }
        }

        return $processed;
    }

    private function rotatePendingTask(int $taskId): array
    {
        $result = DB::transaction(function () use ($taskId): array {
            /** @var RiskTask|null $task */
            $task = RiskTask::query()->whereKey($taskId)->lockForUpdate()->first();
            if (!$task || $task->status !== RiskTask::STATUS_PENDING) {
                return ['outcome' => 'skip'];
            }

            $now = now();
            $nowTimestamp = $now->timestamp;
            if ($task->next_attempt_at && $task->next_attempt_at->timestamp > $nowTimestamp) {
                return ['outcome' => 'skip'];
            }

            try {
                $oldToken = $this->secrets->decryptToken((string) $task->old_token_encrypted);
            } catch (Throwable) {
                $task->forceFill([
                    'status' => RiskTask::STATUS_BLOCKED,
                    'next_attempt_at' => null,
                    'attempt_count' => $task->attempt_count + 1,
                    'last_error' => '无法解密持久化旧 Token，任务已停止',
                ])->save();

                return ['outcome' => 'blocked', 'reason' => '无法解密持久化旧 Token，任务已停止'];
            }

            $candidates = User::query()
                ->where('token', $oldToken)
                ->lockForUpdate()
                ->get();
            // MySQL 默认排序规则可能不区分大小写；这里按 Token 原文再次精确比较。
            $matches = $candidates
                ->filter(fn (User $user) => $user->getRawOriginal('token') === $oldToken)
                ->values();

            if ($matches->count() > 1) {
                $reason = '旧 Token 匹配到多个用户，已停止并等待人工处理';
                $task->forceFill([
                    'status' => RiskTask::STATUS_BLOCKED,
                    'next_attempt_at' => null,
                    'attempt_count' => $task->attempt_count + 1,
                    'last_error' => $reason,
                ])->save();

                return ['outcome' => 'blocked', 'reason' => $reason];
            }

            if ($matches->isEmpty()) {
                $note = 'already_absent';
                $task->forceFill([
                    'status' => RiskTask::STATUS_ROTATED,
                    'rotated_at' => $now,
                    'ready_to_ack_at' => null,
                    'next_attempt_at' => $now,
                    'attempt_count' => 0,
                    'last_error' => null,
                    'rotation_note' => $note,
                ])->save();

                return ['outcome' => 'rotated', 'user_id' => $task->user_id, 'note' => $note];
            }

            /** @var User $user */
            $user = $matches->first();

            if ($this->config->userCooldownMinutes > 0) {
                $cutoff = $now->copy()->subMinutes($this->config->userCooldownMinutes)->timestamp;
                $lastRotation = RiskTask::query()
                    ->where('instance_id', $this->config->instanceId())
                    ->where('user_id', $user->id)
                    ->where('id', '!=', $task->id)
                    ->whereIn('status', [
                        RiskTask::STATUS_ROTATED,
                        RiskTask::STATUS_READY_TO_ACK,
                        RiskTask::STATUS_ACKED,
                    ])
                    ->whereNotNull('rotated_at')
                    ->where('rotated_at', '>', $cutoff)
                    ->orderByDesc('rotated_at')
                    ->first();

                if ($lastRotation) {
                    $until = $lastRotation->rotated_at->copy()->addMinutes($this->config->userCooldownMinutes);
                    if ($until->timestamp > $nowTimestamp) {
                        $task->forceFill([
                            'user_id' => $user->id,
                            'next_attempt_at' => $until,
                            'attempt_count' => 0,
                            'last_error' => '用户轮换冷却中',
                        ])->save();

                        return ['outcome' => 'deferred', 'user_id' => $user->id];
                    }
                }
            }

            $newToken = $this->tokenGenerator->generateUnique($oldToken);
            $affected = DB::table('v2_user')
                ->where('id', $user->id)
                ->where('token', $oldToken)
                ->update([
                    'token' => $newToken,
                    'updated_at' => $now->timestamp,
                ]);

            if ($affected !== 1) {
                $stillExists = DB::table('v2_user')->where('token', $oldToken)->exists();
                if ($stillExists) {
                    throw new RuntimeException('条件更新未命中，旧 Token 仍存在');
                }

                $note = 'already_absent';
                $task->forceFill([
                    'status' => RiskTask::STATUS_ROTATED,
                    'user_id' => $user->id,
                    'rotated_at' => $now,
                    'ready_to_ack_at' => null,
                    'next_attempt_at' => $now,
                    'attempt_count' => 0,
                    'last_error' => null,
                    'rotation_note' => $note,
                ])->save();

                return ['outcome' => 'rotated', 'user_id' => $user->id, 'note' => $note];
            }

            $note = 'rotated';
            $task->forceFill([
                'status' => RiskTask::STATUS_ROTATED,
                'user_id' => $user->id,
                'new_token_fingerprint' => $this->secrets->fingerprint($this->config->instanceId(), $newToken),
                'rotated_at' => $now,
                'ready_to_ack_at' => null,
                'next_attempt_at' => $now,
                'attempt_count' => 0,
                'last_error' => null,
                'rotation_note' => $note,
            ])->save();

            return ['outcome' => 'rotated', 'user_id' => $user->id, 'note' => $note];
        }, 3);

        if ($result['outcome'] === 'blocked') {
            $this->logBlockedTask($taskId, $result['reason']);
        }

        return $result;
    }

    private function finalizeRotatedTask(int $taskId, array &$stats): void
    {
        /** @var RiskTask|null $task */
        $task = RiskTask::query()->whereKey($taskId)->first();
        if (!$task || $task->status !== RiskTask::STATUS_ROTATED) {
            return;
        }

        try {
            $oldToken = $this->secrets->decryptToken((string) $task->old_token_encrypted);
        } catch (Throwable) {
            $this->blockTask($task, '无法解密持久化旧 Token，无法确认失效');
            $stats['blocked']++;
            $stats['errors']++;

            return;
        }

        try {
            $this->cacheInvalidator->forgetForToken($oldToken);
        } catch (Throwable $e) {
            $this->recordTaskFailure($task->id, '清理订阅缓存失败（' . class_basename($e) . '）');
            $stats['errors']++;

            return;
        }

        try {
            $stillExists = User::query()
                ->where('token', $oldToken)
                ->get(['id', 'token'])
                ->contains(fn (User $user) => $user->getRawOriginal('token') === $oldToken);
        } catch (Throwable $e) {
            $this->recordTaskFailure($task->id, '无法复核旧 Token 是否已移除（' . class_basename($e) . '）');
            $stats['errors']++;

            return;
        }
        if ($stillExists) {
            $this->recordTaskFailure($task->id, '旧 Token 仍存在于 XBoard，任务不会再次轮换，等待人工处理');
            $stats['errors']++;

            return;
        }

        try {
            $this->subscriptionProbe->verifyInvalid($oldToken);
        } catch (SubscriptionProbeException $e) {
            $this->recordTaskFailure($task->id, $e->getMessage());
            $stats['errors']++;

            return;
        } catch (Throwable $e) {
            $this->recordTaskFailure($task->id, '订阅入口失效验证失败（' . class_basename($e) . '）');
            $stats['errors']++;

            return;
        }

        $nowTimestamp = now()->timestamp;
        $updated = RiskTask::query()
            ->whereKey($task->id)
            ->where('status', RiskTask::STATUS_ROTATED)
            ->update([
                'status' => RiskTask::STATUS_READY_TO_ACK,
                'ready_to_ack_at' => $nowTimestamp,
                'next_attempt_at' => $nowTimestamp,
                'attempt_count' => 0,
                'last_error' => null,
                'updated_at' => $nowTimestamp,
            ]);
        if ($updated === 1) {
            $stats['ready_to_ack']++;
            Log::info('SubGate 风险任务已确认旧 Token 失效，等待 ack', [
                'task_id' => $task->id,
                'user_id' => $task->user_id,
            ]);
        }
    }

    private function ackReadyTasks(array &$stats): void
    {
        $now = now()->timestamp;
        $tasks = RiskTask::query()
            ->where('instance_id', $this->config->instanceId())
            ->where('status', RiskTask::STATUS_READY_TO_ACK)
            ->where(function ($query) use ($now): void {
                $query->whereNull('next_attempt_at')->orWhere('next_attempt_at', '<=', $now);
            })
            ->orderBy('next_attempt_at')
            ->orderBy('id')
            ->limit($this->config->ackBatchSize)
            ->get();
        if ($tasks->isEmpty()) {
            return;
        }

        $byToken = [];
        foreach ($tasks as $task) {
            try {
                $oldToken = $this->secrets->decryptToken((string) $task->old_token_encrypted);
            } catch (Throwable) {
                $this->blockTask($task, '无法解密待 ack 的旧 Token，任务已停止');
                $stats['blocked']++;
                $stats['errors']++;
                continue;
            }
            $byToken[$oldToken][] = $task;
        }
        if ($byToken === []) {
            return;
        }

        try {
            $reportedNew = $this->client->ack(array_keys($byToken));
        } catch (Throwable $e) {
            $error = $this->safeError($e, 'SubGate ack 请求失败');
            foreach ($byToken as $taskList) {
                foreach ($taskList as $task) {
                    $this->recordTaskFailure($task->id, $error);
                }
            }
            $stats['errors']++;

            return;
        }

        $ackedTaskIds = [];
        $now = now()->timestamp;
        foreach ($byToken as $taskList) {
            foreach ($taskList as $task) {
                $updated = RiskTask::query()
                    ->whereKey($task->id)
                    ->where('status', RiskTask::STATUS_READY_TO_ACK)
                    ->update([
                        'status' => RiskTask::STATUS_ACKED,
                        'acked_at' => $now,
                        'next_attempt_at' => null,
                        'attempt_count' => 0,
                        'last_error' => null,
                        'old_token_encrypted' => null,
                        'updated_at' => $now,
                    ]);
                if ($updated === 1) {
                    $ackedTaskIds[] = $task->id;
                }
            }
        }

        $stats['acked'] += count($ackedTaskIds);
        $stats['ack_reported_new'] += $reportedNew;
        Log::info('SubGate 风险任务已 ack', [
            'task_ids' => $ackedTaskIds,
            'reported_new' => $reportedNew,
        ]);
    }

    private function fetchRiskReport(array &$stats): ?array
    {
        try {
            $report = $this->client->fetchRisks();
        } catch (Throwable $e) {
            $attempt = $this->metaInt('poll_attempt_count') + 1;
            $error = $this->safeError($e, '获取风险列表失败');
            $this->metaSet('poll_attempt_count', (string) $attempt);
            $this->metaSet('last_poll_error', $error);
            $this->metaSet('next_poll_at', (string) now()->addSeconds($this->retryDelay($attempt))->timestamp);
            $stats['errors']++;
            Log::warning('SubGate 风险列表获取失败', ['attempt' => $attempt, 'error' => $error]);

            return null;
        }

        $now = now();
        $this->metaSet('last_poll_at', (string) $now->timestamp);
        $this->metaSet('poll_attempt_count', '0');

        $riskGeoReady = $report['risk_geo_ready'] ?? $report['geo_loaded'];
        if (!$riskGeoReady) {
            $error = 'SubGate 大陆城市 GeoIP 库未就绪，暂停接收新风险任务';
            $this->metaSet('last_poll_error', $error);
            $this->metaSet('next_poll_at', (string) $now->copy()->addMinutes($this->config->pollMinutes)->timestamp);
            $stats['geo_unavailable'] = true;
            Log::warning($error);

            return null;
        }

        $this->metaSet('last_poll_error', '');
        $this->metaSet('next_poll_at', (string) $now->copy()->addMinutes($this->config->pollMinutes)->timestamp);
        $stats['polled'] = true;
        $stats['risk_tokens'] = count($report['tokens']);

        return $report;
    }

    private function upsertReportTasks(array $tokens, array &$stats): void
    {
        $now = now();
        $active = $this->config->isActiveMode();

        foreach ($tokens as $token) {
            $stats['risk_seen']++;
            $fingerprint = $this->secrets->fingerprint($this->config->instanceId(), $token['token']);
            $risk = [
                'risk_city_count' => $token['city_count'],
                'risk_province_count' => $token['province_count'],
                'risk_effective_city_count' => $token['effective_city_count'],
                'risk_effective_province_count' => $token['effective_province_count'],
                'risk_changes' => $token['changes'],
                'risk_province_changes' => $token['province_changes'],
                'risk_ips' => $token['ips'],
                'risk_reqs' => $token['reqs'],
                'risk_effective_cities' => $token['effective_cities'],
                'risk_cities' => $token['cities'],
                'risk_first_seen_at' => $this->parseTime($token['first_ts'], $now),
                'risk_last_seen_at' => $this->parseTime($token['last_ts'], $now),
                'last_detected_at' => $now,
            ];

            $task = RiskTask::query()->firstOrCreate(
                [
                    'instance_id' => $this->config->instanceId(),
                    'token_fingerprint' => $fingerprint,
                ],
                array_merge($risk, [
                    'old_token_encrypted' => $this->secrets->encryptToken($token['token']),
                    'status' => $active ? RiskTask::STATUS_PENDING : RiskTask::STATUS_OBSERVED,
                    'first_detected_at' => $now,
                    'next_attempt_at' => $active ? $now : null,
                ])
            );

            if ($task->wasRecentlyCreated) {
                $stats[$active ? 'pending_created' : 'observed']++;
                continue;
            }

            $task->fill($risk);
            if ($task->status === RiskTask::STATUS_OBSERVED && $active) {
                $task->status = RiskTask::STATUS_PENDING;
                $task->next_attempt_at = $now;
                $task->attempt_count = 0;
                $task->last_error = null;
                if (!$task->old_token_encrypted) {
                    $task->old_token_encrypted = $this->secrets->encryptToken($token['token']);
                }
            }
            if ($task->status === RiskTask::STATUS_PENDING && !$task->old_token_encrypted) {
                $task->old_token_encrypted = $this->secrets->encryptToken($token['token']);
            }
            $task->save();
        }
    }

    private function recordTaskFailure(int $taskId, string $error): void
    {
        /** @var RiskTask|null $task */
        $task = RiskTask::query()->whereKey($taskId)->first();
        if (!$task || in_array($task->status, [RiskTask::STATUS_ACKED, RiskTask::STATUS_BLOCKED], true)) {
            return;
        }

        $attempt = $task->attempt_count + 1;
        $task->forceFill([
            'attempt_count' => $attempt,
            'last_error' => $error,
            'next_attempt_at' => now()->addSeconds($this->retryDelay($attempt)),
        ])->save();

        Log::warning('SubGate 风险任务处理失败', [
            'task_id' => $taskId,
            'user_id' => $task->user_id,
            'status' => $task->status,
            'attempt' => $attempt,
            'error' => $error,
        ]);
    }

    private function blockTask(RiskTask $task, string $reason): void
    {
        $fresh = RiskTask::query()->whereKey($task->id)->first();
        if (!$fresh || $fresh->status === RiskTask::STATUS_ACKED) {
            return;
        }
        $fresh->forceFill([
            'status' => RiskTask::STATUS_BLOCKED,
            'next_attempt_at' => null,
            'attempt_count' => $fresh->attempt_count + 1,
            'last_error' => $reason,
        ])->save();
        $this->logBlockedTask($fresh->id, $reason, $fresh->user_id);
    }

    private function logBlockedTask(int $taskId, string $reason, ?int $userId = null): void
    {
        Log::warning('SubGate 风险任务已停止并需要人工处理', [
            'task_id' => $taskId,
            'user_id' => $userId,
            'error' => $reason,
        ]);
    }

    private function isPollDue(): bool
    {
        $next = $this->metaInt('next_poll_at');

        return $next === 0 || now()->timestamp >= $next;
    }

    private function retryDelay(int $attempt): int
    {
        $shift = min(20, max(0, $attempt - 1));
        $delay = min($this->config->retryMaxSeconds, $this->config->retryBaseSeconds * (2 ** $shift));
        $jitterCap = min(300, intdiv($delay, 5));
        $jitter = $jitterCap > 0 ? random_int(0, $jitterCap) : 0;

        return min($this->config->retryMaxSeconds, $delay + $jitter);
    }

    private function safeError(Throwable $e, string $fallback): string
    {
        if ($e instanceof SubgateClientException || $e instanceof SubscriptionProbeException) {
            return $e->getMessage();
        }
        if ($e instanceof DecryptException) {
            return '任务敏感字段解密失败';
        }
        if ($e instanceof RuntimeException && str_starts_with($e->getMessage(), '无法生成唯一的订阅 Token')) {
            return $e->getMessage();
        }

        return $fallback . '（' . class_basename($e) . '）';
    }

    private function parseTime(string $value, Carbon $fallback): Carbon
    {
        try {
            return Carbon::parse($value)->utc();
        } catch (Throwable) {
            return $fallback->copy();
        }
    }

    private function metaGet(string $key): ?string
    {
        $value = RiskMeta::query()
            ->where('instance_id', $this->config->instanceId())
            ->where('key', $key)
            ->value('value');

        return $value === null ? null : (string) $value;
    }

    private function metaString(string $key): string
    {
        return $this->metaGet($key) ?? '';
    }

    private function metaInt(string $key): int
    {
        $value = $this->metaGet($key);

        return $value !== null && is_numeric($value) ? (int) $value : 0;
    }

    private function metaSet(string $key, string $value): void
    {
        RiskMeta::query()->updateOrCreate(
            [
                'instance_id' => $this->config->instanceId(),
                'key' => $key,
            ],
            ['value' => $value]
        );
    }

    private function formatTimestamp(int $timestamp): ?string
    {
        return $timestamp > 0 ? Carbon::createFromTimestamp($timestamp)->toIso8601String() : null;
    }

    private function serializeTask(RiskTask $task): array
    {
        return [
            'id' => $task->id,
            'token_fingerprint_prefix' => substr((string) $task->token_fingerprint, 0, 12),
            'user_id' => $task->user_id,
            'status' => $task->status,
            'rotation_note' => $task->rotation_note,
            'risk_city_count' => $task->risk_city_count,
            'risk_effective_city_count' => $task->risk_effective_city_count,
            'risk_province_count' => $task->risk_province_count,
            'risk_effective_province_count' => $task->risk_effective_province_count,
            'risk_changes' => $task->risk_changes,
            'risk_province_changes' => $task->risk_province_changes,
            'risk_ips' => $task->risk_ips,
            'risk_reqs' => $task->risk_reqs,
            'risk_effective_cities' => $task->risk_effective_cities ?? [],
            'risk_cities' => $task->risk_cities ?? [],
            'risk_first_seen_at' => $task->risk_first_seen_at?->toIso8601String(),
            'risk_last_seen_at' => $task->risk_last_seen_at?->toIso8601String(),
            'first_detected_at' => $task->first_detected_at->toIso8601String(),
            'last_detected_at' => $task->last_detected_at->toIso8601String(),
            'rotated_at' => $task->rotated_at?->toIso8601String(),
            'ready_to_ack_at' => $task->ready_to_ack_at?->toIso8601String(),
            'acked_at' => $task->acked_at?->toIso8601String(),
            'next_attempt_at' => $task->next_attempt_at?->toIso8601String(),
            'attempt_count' => $task->attempt_count,
            'last_error' => $task->last_error,
        ];
    }

    private static function emptyRunStats(): array
    {
        return [
            'outcome' => 'completed',
            'polled' => false,
            'risk_seen' => 0,
            'risk_tokens' => 0,
            'observed' => 0,
            'pending_created' => 0,
            'rotated' => 0,
            'already_absent' => 0,
            'deferred' => 0,
            'ready_to_ack' => 0,
            'acked' => 0,
            'ack_reported_new' => 0,
            'blocked' => 0,
            'errors' => 0,
            'geo_unavailable' => false,
            'cleanup_deleted' => 0,
            'error' => null,
        ];
    }
}

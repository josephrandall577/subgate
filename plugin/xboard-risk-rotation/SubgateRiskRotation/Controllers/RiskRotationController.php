<?php

namespace Plugin\SubgateRiskRotation\Controllers;

use App\Http\Controllers\Controller;
use App\Services\Plugin\PluginConfigService;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Plugin\SubgateRiskRotation\Services\RiskConfig;
use Plugin\SubgateRiskRotation\Services\RiskRotationDispatcher;
use Plugin\SubgateRiskRotation\Services\RiskRotationService;
use RuntimeException;
use Throwable;

class RiskRotationController extends Controller
{
    private const PLUGIN_CODE = 'subgate_risk_rotation';

    public function status(): JsonResponse
    {
        return response()->json(['data' => $this->service()->status()]);
    }

    public function tasks(Request $request): JsonResponse
    {
        $validated = $request->validate([
            'status' => 'nullable|string|in:observed,pending,rotated,ready_to_ack,acked,blocked',
            'limit' => 'nullable|integer|min:1|max:500',
        ]);

        return response()->json([
            'data' => $this->service()->tasks(
                $validated['status'] ?? null,
                (int) ($validated['limit'] ?? 100)
            ),
        ]);
    }

    public function crudTasks(Request $request): JsonResponse
    {
        app(RiskRotationDispatcher::class)->dispatchAfterResponse();

        return response()->json($this->service()->taskPage($request->only([
            'current',
            'pageSize',
            'search',
            'sort_field',
            'sort_order',
        ])));
    }

    public function crudStatus(): JsonResponse
    {
        app(RiskRotationDispatcher::class)->dispatchAfterResponse();
        $status = $this->service()->status();
        $counts = $status['counts'];

        return response()->json([
            'data' => [[
                'configured' => $status['configured'],
                'mode' => $status['mode'],
                'paused' => $status['paused'],
                'last_poll_at' => $this->timestamp($status['last_poll_at']),
                'next_poll_at' => $this->timestamp($status['next_poll_at']),
                'last_poll_error' => $status['last_poll_error'] ?? '',
                'observed' => $counts['observed'] ?? 0,
                'pending' => $counts['pending'] ?? 0,
                'rotated' => $counts['rotated'] ?? 0,
                'ready_to_ack' => $counts['ready_to_ack'] ?? 0,
                'acked' => $counts['acked'] ?? 0,
                'blocked' => $counts['blocked'] ?? 0,
                'other_instance_unfinished' => $status['other_instance_unfinished'],
            ]],
            'total' => 1,
        ]);
    }

    public function run(): JsonResponse
    {
        $connection = (string) config('queue.default', 'sync');
        if (in_array($connection, ['sync', 'null'], true)) {
            app(RiskRotationDispatcher::class)->dispatchAfterResponse(true);

            return response()->json(['data' => ['queued' => true, 'after_response' => true]], 202);
        }

        \Plugin\SubgateRiskRotation\Jobs\RunRiskRotationJob::dispatch(true);

        return response()->json(['data' => ['queued' => true, 'after_response' => false]], 202);
    }

    public function retry(Request $request): JsonResponse
    {
        $validated = $request->validate([
            'id' => 'required|integer|min:1',
        ]);

        try {
            $task = $this->service()->retryTask((int) $validated['id']);
        } catch (RuntimeException $e) {
            return response()->json(['message' => $e->getMessage()], 409);
        } catch (Throwable) {
            return response()->json(['message' => '任务重试失败'], 500);
        }

        return response()->json(['data' => $task]);
    }

    public function cleanup(): JsonResponse
    {
        return response()->json([
            'data' => ['deleted' => $this->service()->cleanup()],
        ]);
    }

    private function service(): RiskRotationService
    {
        $raw = app(PluginConfigService::class)->getDbConfig(self::PLUGIN_CODE);

        return new RiskRotationService(RiskConfig::fromArray($raw));
    }

    private function timestamp(?string $value): ?int
    {
        if ($value === null || $value === '') {
            return null;
        }

        try {
            return \Carbon\Carbon::parse($value)->timestamp;
        } catch (Throwable) {
            return null;
        }
    }
}

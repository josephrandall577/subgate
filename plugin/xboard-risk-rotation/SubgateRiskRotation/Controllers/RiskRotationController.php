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
class RiskRotationController extends Controller { private const PLUGIN_CODE = 'subgate_risk_rotation'; public function status(): JsonResponse {
return response()->json(['data' => $this->service()->status()]); } public function tasks(Request $request): JsonResponse {
$v = $request->validate(['status' => 'nullable|string|in:observed,pending,rotated,ready_to_ack,acked,blocked', 'limit' => 'nullable|integer|min:1|max:500']);
return response()->json(['data' => $this->service()->tasks($v['status'] ?? null, (int) ($v['limit'] ?? 100))]); } public function crudTasks(Request $request): JsonResponse {
app(RiskRotationDispatcher::class)->dispatchAfterResponse(); return response()->json($this->service()->taskPage($request->only(['current', 'pageSize', 'search', 'sort_field', 'sort_order']))); }
public function crudStatus(): JsonResponse { app(RiskRotationDispatcher::class)->dispatchAfterResponse(); $status = $this->service()->status(); $c = $status['counts'];
$row = ['configured' => $status['configured'], 'mode' => $status['mode'], 'paused' => $status['paused'],
'last_poll_at' => $this->timestamp($status['last_poll_at']), 'next_poll_at' => $this->timestamp($status['next_poll_at']), 'last_poll_error' => $status['last_poll_error'] ?? ''];
foreach (['observed', 'pending', 'rotated', 'ready_to_ack', 'acked', 'blocked'] as $key) $row[$key] = $c[$key] ?? 0; $row['other_instance_unfinished'] = $status['other_instance_unfinished'];
return response()->json(['data' => [$row], 'total' => 1]); } public function run(): JsonResponse { $sync = in_array((string) config('queue.default', 'sync'), ['sync', 'null'], true); if ($sync) {
app(RiskRotationDispatcher::class)->dispatchAfterResponse(true); } else { \Plugin\SubgateRiskRotation\Jobs\RunRiskRotationJob::dispatch(true); }
return response()->json(['data' => ['queued' => true, 'after_response' => $sync]], 202); } public function retry(Request $request): JsonResponse {
$v = $request->validate(['id' => 'required|integer|min:1']); try { return response()->json(['data' => $this->service()->retryTask((int) $v['id'])]); } catch (RuntimeException $e) {
return response()->json(['message' => $e->getMessage()], 409); } catch (Throwable) { return response()->json(['message' => '任务重试失败'], 500); } } public function cleanup(): JsonResponse {
return response()->json(['data' => ['deleted' => $this->service()->cleanup()]]); } private function service(): RiskRotationService {
return new RiskRotationService(RiskConfig::fromArray(app(PluginConfigService::class)->getDbConfig(self::PLUGIN_CODE))); } private function timestamp(?string $value): ?int {
if ($value === null || $value === '') return null; try { return \Carbon\Carbon::parse($value)->timestamp; } catch (Throwable) { return null; } } }

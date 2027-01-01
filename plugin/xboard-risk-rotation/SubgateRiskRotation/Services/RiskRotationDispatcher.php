<?php
namespace Plugin\SubgateRiskRotation\Services;
use App\Models\Plugin as PluginModel;
use App\Services\Plugin\PluginConfigService;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Log;
use Plugin\SubgateRiskRotation\Jobs\RunRiskRotationJob;
use Throwable;
class RiskRotationDispatcher { public function dispatchForRequest(): void { if ($this->isSync()) { $this->dispatchAfterResponse(); return; } $this->dispatchDue(); }
public function dispatchAfterResponse(bool $force = false): void { app()->terminating(fn () => $this->dispatchDue($force)); } public function dispatchDue(bool $force = false): void { try {
if (!$force && !Cache::add('subgate_risk_rotation:autodispatch', 1, 50)) return; if (!PluginModel::query()->where('code', 'subgate_risk_rotation')->where('is_enabled', true)->exists()) return;
$config = RiskConfig::fromArray(app(PluginConfigService::class)->getDbConfig('subgate_risk_rotation')); if ($config->configurationError() !== null || $config->paused) return; if ($this->isSync()) {
(new RunRiskRotationJob($force))->handle(); } else { RunRiskRotationJob::dispatch($force); } } catch (Throwable $e) { Log::warning('SubGate 风险任务自动投递失败', ['exception' => $e::class]); } }
private function isSync(): bool { return in_array((string) config('queue.default', 'sync'), ['sync', 'null'], true); } }

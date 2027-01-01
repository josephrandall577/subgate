<?php
namespace Plugin\SubgateRiskRotation;
use App\Models\Plugin as PluginModel;
use App\Services\Plugin\AbstractPlugin;
use App\Services\Plugin\PluginConfigService;
use Illuminate\Console\Scheduling\Schedule;
use Illuminate\Support\Facades\Log;
use Plugin\SubgateRiskRotation\Services\RiskConfig;
use Plugin\SubgateRiskRotation\Services\RiskRotationDispatcher;
use Plugin\SubgateRiskRotation\Services\RiskRotationService;
use Plugin\SubgateRiskRotation\Services\TaskSecretStore;
use Throwable;
class Plugin extends AbstractPlugin { public function boot(): void { $this->listen('client.subscribe.before', fn () => app(RiskRotationDispatcher::class)->dispatchForRequest()); }
public function install(): void { app(TaskSecretStore::class)->ensureFingerprintKey(); }
public function update(string $oldVersion, string $newVersion): void { app(TaskSecretStore::class)->ensureFingerprintKey(); } public function schedule(Schedule $schedule): void {
$schedule->call(function (): void { try { if (!PluginModel::query()->where('code', 'subgate_risk_rotation')->where('is_enabled', true)->exists()) return;
$raw = app(PluginConfigService::class)->getDbConfig('subgate_risk_rotation'); (new RiskRotationService(RiskConfig::fromArray($raw)))->run(false); } catch (Throwable $e) {
Log::warning('SubGate 风险 Token 定时任务异常', ['exception' => $e::class]); } })->name('subgate-risk-rotation')->everyMinute()->withoutOverlapping(120)->onOneServer(); } }

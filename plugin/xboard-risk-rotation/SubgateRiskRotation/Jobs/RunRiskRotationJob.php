<?php
namespace Plugin\SubgateRiskRotation\Jobs;
use App\Models\Plugin as PluginModel;
use App\Services\Plugin\PluginConfigService;
use Illuminate\Bus\Queueable;
use Illuminate\Contracts\Queue\ShouldBeUnique;
use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Foundation\Bus\Dispatchable;
use Illuminate\Queue\InteractsWithQueue;
use Illuminate\Queue\SerializesModels;
use Plugin\SubgateRiskRotation\Services\RiskConfig;
use Plugin\SubgateRiskRotation\Services\RiskRotationService;
class RunRiskRotationJob implements ShouldQueue, ShouldBeUnique {
use Dispatchable, InteractsWithQueue, Queueable, SerializesModels;
public int $tries = 1; public int $timeout = 60; public bool $failOnTimeout = true; public int $uniqueFor = 90; public function __construct(public readonly bool $force = false) {}
public function uniqueId(): string { return 'subgate-risk-rotation'; } public function handle(): void {
if (!PluginModel::query()->where('code', 'subgate_risk_rotation')->where('is_enabled', true)->exists()) return;
$config = RiskConfig::fromArray(app(PluginConfigService::class)->getDbConfig('subgate_risk_rotation')); if ($config->configurationError() !== null || $config->paused) return;
(new RiskRotationService($config))->run($this->force); } }

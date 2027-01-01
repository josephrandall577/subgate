<?php

namespace Plugin\SubgateRiskRotation\Services;

use App\Models\Plugin as PluginModel;
use App\Services\Plugin\PluginConfigService;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Log;
use Plugin\SubgateRiskRotation\Jobs\RunRiskRotationJob;
use Throwable;

class RiskRotationDispatcher
{
    public function dispatchForRequest(): void
    {
        $connection = (string) config('queue.default', 'sync');
        if (in_array($connection, ['sync', 'null'], true)) {
            $this->dispatchAfterResponse();

            return;
        }

        $this->dispatchDue();
    }

    public function dispatchAfterResponse(bool $force = false): void
    {
        app()->terminating(function () use ($force): void {
            $this->dispatchDue($force);
        });
    }

    public function dispatchDue(bool $force = false): void
    {
        try {
            if (!$force && !Cache::add('subgate_risk_rotation:autodispatch', 1, 50)) {
                return;
            }

            $enabled = PluginModel::query()
                ->where('code', 'subgate_risk_rotation')
                ->where('is_enabled', true)
                ->exists();
            if (!$enabled) {
                return;
            }

            $raw = app(PluginConfigService::class)->getDbConfig('subgate_risk_rotation');
            $config = RiskConfig::fromArray($raw);
            if ($config->configurationError() !== null || $config->paused) {
                return;
            }

            $connection = (string) config('queue.default', 'sync');
            if (in_array($connection, ['sync', 'null'], true)) {
                (new RunRiskRotationJob($force))->handle();

                return;
            }

            RunRiskRotationJob::dispatch($force);
        } catch (Throwable $e) {
            Log::warning('SubGate 风险任务自动投递失败', ['exception' => $e::class]);
        }
    }
}

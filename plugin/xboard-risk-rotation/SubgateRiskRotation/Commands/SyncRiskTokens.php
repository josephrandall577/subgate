<?php

namespace Plugin\SubgateRiskRotation\Commands;

use App\Services\Plugin\PluginConfigService;
use Illuminate\Console\Command;
use Plugin\SubgateRiskRotation\Services\RiskConfig;
use Plugin\SubgateRiskRotation\Services\RiskRotationService;

class SyncRiskTokens extends Command
{
    protected $signature = 'subgate-risk:sync {--force : 忽略轮询周期立即查询 SubGate} {--json : 输出 JSON}';

    protected $description = '执行一次 SubGate 风险 Token 恢复、轮换和 ack 流程';

    public function handle(): int
    {
        $raw = app(PluginConfigService::class)->getDbConfig('subgate_risk_rotation');
        $service = new RiskRotationService(RiskConfig::fromArray($raw));
        $result = $service->run((bool) $this->option('force'));

        if ($this->option('json')) {
            $this->line(json_encode($result, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES));
        } else {
            $this->info(sprintf(
                '执行结果: %s；风险 %d，轮换 %d，旧 Token 已不存在 %d，已 ack %d，阻止 %d，错误 %d',
                $result['outcome'],
                $result['risk_tokens'],
                $result['rotated'],
                $result['already_absent'],
                $result['acked'],
                $result['blocked'],
                $result['errors']
            ));
            if ($result['error']) {
                $this->warn($result['error']);
            }
        }

        return $result['outcome'] === 'config_error' ? self::FAILURE : self::SUCCESS;
    }
}

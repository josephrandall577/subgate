<?php

namespace Plugin\SubgateRiskRotation\Services;

use Illuminate\Support\Facades\Cache;

class CacheInvalidator
{
    public function forgetForToken(string $token): void
    {
        // 当前 XBoard 订阅链路直接查询 v2_user，这里清理旧版本/兼容代码使用的订阅缓存。
        Cache::forget("user_subscription_{$token}");
    }
}

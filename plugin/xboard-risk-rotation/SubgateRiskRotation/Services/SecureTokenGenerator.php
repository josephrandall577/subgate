<?php

namespace Plugin\SubgateRiskRotation\Services;

use Illuminate\Support\Facades\DB;
use RuntimeException;

class SecureTokenGenerator
{
    public function generateUnique(string $currentToken): string
    {
        for ($i = 0; $i < 8; $i++) {
            $candidate = bin2hex(random_bytes(16));
            if ($candidate === $currentToken) {
                continue;
            }
            if (!DB::table('v2_user')->where('token', $candidate)->exists()) {
                return $candidate;
            }
        }

        throw new RuntimeException('无法生成唯一的订阅 Token');
    }
}

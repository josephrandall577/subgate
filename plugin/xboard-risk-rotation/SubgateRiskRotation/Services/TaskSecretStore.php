<?php

namespace Plugin\SubgateRiskRotation\Services;

use Illuminate\Contracts\Encryption\DecryptException;
use Illuminate\Support\Facades\Crypt;
use Illuminate\Support\Facades\DB;

class TaskSecretStore
{
    private const FINGERPRINT_KEY_NAME = 'fingerprint_key';
    private ?string $fingerprintKey = null;

    public function ensureFingerprintKey(): string
    {
        if ($this->fingerprintKey !== null) {
            return $this->fingerprintKey;
        }

        $existing = DB::table('v2_subgate_risk_secrets')
            ->where('name', self::FINGERPRINT_KEY_NAME)
            ->first();

        if ($existing) {
            return $this->fingerprintKey = Crypt::decryptString($existing->value);
        }

        return $this->fingerprintKey = DB::transaction(function (): string {
            $row = DB::table('v2_subgate_risk_secrets')
                ->where('name', self::FINGERPRINT_KEY_NAME)
                ->lockForUpdate()
                ->first();

            if ($row) {
                return Crypt::decryptString($row->value);
            }

            $key = bin2hex(random_bytes(32));
            $now = now();
            DB::table('v2_subgate_risk_secrets')->insert([
                'name' => self::FINGERPRINT_KEY_NAME,
                'value' => Crypt::encryptString($key),
                'created_at' => $now,
                'updated_at' => $now,
            ]);

            return $key;
        }, 3);
    }

    public function fingerprint(string $instanceId, string $token): string
    {
        return hash_hmac(
            'sha256',
            $instanceId . "\0" . $token,
            $this->ensureFingerprintKey()
        );
    }

    public function encryptToken(string $token): string
    {
        return Crypt::encryptString($token);
    }

    /**
     * @throws DecryptException
     */
    public function decryptToken(string $encrypted): string
    {
        return Crypt::decryptString($encrypted);
    }
}

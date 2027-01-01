<?php
namespace Plugin\SubgateRiskRotation\Models;
use Illuminate\Database\Eloquent\Model;
class RiskTask extends Model { public const STATUS_OBSERVED = 'observed'; public const STATUS_PENDING = 'pending'; public const STATUS_ROTATED = 'rotated';
public const STATUS_READY_TO_ACK = 'ready_to_ack'; public const STATUS_ACKED = 'acked'; public const STATUS_BLOCKED = 'blocked'; public const STATUSES = [
self::STATUS_OBSERVED, self::STATUS_PENDING, self::STATUS_ROTATED, self::STATUS_READY_TO_ACK, self::STATUS_ACKED, self::STATUS_BLOCKED, ]; protected $table = 'v2_subgate_risk_tasks';
protected $dateFormat = 'U'; protected $guarded = ['id']; protected $casts = [ 'user_id' => 'integer', 'risk_city_count' => 'integer', 'risk_effective_city_count' => 'integer',
'risk_province_count' => 'integer', 'risk_effective_province_count' => 'integer', 'risk_changes' => 'integer', 'risk_province_changes' => 'integer', 'risk_ips' => 'integer',
'risk_reqs' => 'integer', 'attempt_count' => 'integer', 'risk_effective_cities' => 'array', 'risk_cities' => 'array',
'risk_first_seen_at' => 'datetime', 'risk_last_seen_at' => 'datetime', 'first_detected_at' => 'datetime', 'last_detected_at' => 'datetime', 'rotated_at' => 'datetime', 'ready_to_ack_at' => 'datetime',
'acked_at' => 'datetime', 'next_attempt_at' => 'datetime', ]; }

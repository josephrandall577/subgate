<?php

namespace Plugin\SubgateRiskRotation\Models;

use Carbon\Carbon;
use Illuminate\Database\Eloquent\Model;

/**
 * @property int $id
 * @property string $instance_id
 * @property string $token_fingerprint
 * @property string|null $old_token_encrypted
 * @property string|null $new_token_fingerprint
 * @property int|null $user_id
 * @property string $status
 * @property int $risk_city_count
 * @property int $risk_effective_city_count
 * @property int|null $risk_province_count
 * @property int|null $risk_effective_province_count
 * @property int $risk_changes
 * @property int|null $risk_province_changes
 * @property int $risk_ips
 * @property int $risk_reqs
 * @property array|null $risk_effective_cities
 * @property array|null $risk_cities
 * @property Carbon|null $risk_first_seen_at
 * @property Carbon|null $risk_last_seen_at
 * @property Carbon $first_detected_at
 * @property Carbon $last_detected_at
 * @property Carbon|null $rotated_at
 * @property Carbon|null $ready_to_ack_at
 * @property Carbon|null $acked_at
 * @property Carbon|null $next_attempt_at
 * @property int $attempt_count
 * @property string|null $last_error
 * @property string|null $rotation_note
 * @property Carbon $created_at
 * @property Carbon $updated_at
 * @property-read int $total
 */
class RiskTask extends Model
{
    public const STATUS_OBSERVED = 'observed';
    public const STATUS_PENDING = 'pending';
    public const STATUS_ROTATED = 'rotated';
    public const STATUS_READY_TO_ACK = 'ready_to_ack';
    public const STATUS_ACKED = 'acked';
    public const STATUS_BLOCKED = 'blocked';

    public const STATUSES = [
        self::STATUS_OBSERVED,
        self::STATUS_PENDING,
        self::STATUS_ROTATED,
        self::STATUS_READY_TO_ACK,
        self::STATUS_ACKED,
        self::STATUS_BLOCKED,
    ];

    protected $table = 'v2_subgate_risk_tasks';

    protected $dateFormat = 'U';

    protected $guarded = ['id'];

    protected $casts = [
        'user_id' => 'integer',
        'risk_city_count' => 'integer',
        'risk_effective_city_count' => 'integer',
        'risk_province_count' => 'integer',
        'risk_effective_province_count' => 'integer',
        'risk_changes' => 'integer',
        'risk_province_changes' => 'integer',
        'risk_ips' => 'integer',
        'risk_reqs' => 'integer',
        'risk_effective_cities' => 'array',
        'risk_cities' => 'array',
        'risk_first_seen_at' => 'datetime',
        'risk_last_seen_at' => 'datetime',
        'first_detected_at' => 'datetime',
        'last_detected_at' => 'datetime',
        'rotated_at' => 'datetime',
        'ready_to_ack_at' => 'datetime',
        'acked_at' => 'datetime',
        'next_attempt_at' => 'datetime',
        'attempt_count' => 'integer',
    ];
}

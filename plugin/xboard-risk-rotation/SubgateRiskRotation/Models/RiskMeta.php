<?php

namespace Plugin\SubgateRiskRotation\Models;

use Carbon\Carbon;
use Illuminate\Database\Eloquent\Model;

/**
 * @property int $id
 * @property string $instance_id
 * @property string $key
 * @property string|null $value
 * @property Carbon $created_at
 * @property Carbon $updated_at
 */
class RiskMeta extends Model
{
    protected $table = 'v2_subgate_risk_meta';

    protected $guarded = ['id'];
}

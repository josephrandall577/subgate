<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration {
    public function up(): void
    {
        Schema::create('v2_subgate_risk_secrets', function (Blueprint $table) {
            $table->id();
            $table->string('name', 64)->unique();
            $table->longText('value');
            $table->timestamps();
        });

        Schema::create('v2_subgate_risk_meta', function (Blueprint $table) {
            $table->id();
            $table->string('instance_id', 64);
            $table->string('key', 64);
            $table->longText('value')->nullable();
            $table->timestamps();

            $table->unique(['instance_id', 'key'], 'subgate_risk_meta_identity_unique');
        });

        Schema::create('v2_subgate_risk_tasks', function (Blueprint $table) {
            $table->id();
            $table->string('instance_id', 64);
            $table->char('token_fingerprint', 64);
            $table->text('old_token_encrypted')->nullable();
            $table->char('new_token_fingerprint', 64)->nullable();
            $table->unsignedBigInteger('user_id')->nullable();
            $table->string('status', 24);
            $table->unsignedInteger('risk_city_count')->default(0);
            $table->unsignedInteger('risk_effective_city_count')->default(0);
            $table->unsignedInteger('risk_changes')->default(0);
            $table->unsignedInteger('risk_ips')->default(0);
            $table->unsignedInteger('risk_reqs')->default(0);
            $table->json('risk_effective_cities')->nullable();
            $table->json('risk_cities')->nullable();
            $table->unsignedBigInteger('risk_first_seen_at')->nullable();
            $table->unsignedBigInteger('risk_last_seen_at')->nullable();
            $table->unsignedBigInteger('first_detected_at');
            $table->unsignedBigInteger('last_detected_at');
            $table->unsignedBigInteger('rotated_at')->nullable();
            $table->unsignedBigInteger('ready_to_ack_at')->nullable();
            $table->unsignedBigInteger('acked_at')->nullable();
            $table->unsignedBigInteger('next_attempt_at')->nullable();
            $table->unsignedInteger('attempt_count')->default(0);
            $table->text('last_error')->nullable();
            $table->string('rotation_note', 64)->nullable();
            $table->unsignedBigInteger('created_at');
            $table->unsignedBigInteger('updated_at');

            $table->unique(['instance_id', 'token_fingerprint'], 'subgate_risk_task_identity_unique');
            $table->index(['status', 'next_attempt_at'], 'subgate_risk_task_due_idx');
            $table->index(['instance_id', 'user_id', 'rotated_at'], 'subgate_risk_task_cooldown_idx');
        });

        // XBoard 当前版本没有给 v2_user.token 建索引；精确查询需要避免全表锁定。
        if (Schema::hasTable('v2_user')) {
            Schema::table('v2_user', function (Blueprint $table) {
                $table->index('token', 'subgate_risk_user_token_idx');
            });
        }
    }

    public function down(): void
    {
        if (Schema::hasTable('v2_user')) {
            Schema::table('v2_user', function (Blueprint $table) {
                $table->dropIndex('subgate_risk_user_token_idx');
            });
        }

        Schema::dropIfExists('v2_subgate_risk_tasks');
        Schema::dropIfExists('v2_subgate_risk_meta');
        Schema::dropIfExists('v2_subgate_risk_secrets');
    }
};

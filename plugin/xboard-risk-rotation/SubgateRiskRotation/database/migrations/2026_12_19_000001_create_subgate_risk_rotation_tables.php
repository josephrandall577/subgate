<?php
use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;
return new class extends Migration { public function up(): void { Schema::create('v2_subgate_risk_secrets', function (Blueprint $t) {
$t->id(); $t->string('name', 64)->unique(); $t->longText('value'); $t->timestamps(); }); Schema::create('v2_subgate_risk_meta', function (Blueprint $t) {
$t->id(); $t->string('instance_id', 64); $t->string('key', 64); $t->longText('value')->nullable(); $t->timestamps(); $t->unique(['instance_id', 'key'], 'subgate_risk_meta_identity_unique'); });
Schema::create('v2_subgate_risk_tasks', function (Blueprint $t) { $t->id(); $t->string('instance_id', 64); $t->char('token_fingerprint', 64); $t->text('old_token_encrypted')->nullable();
$t->char('new_token_fingerprint', 64)->nullable(); $t->unsignedBigInteger('user_id')->nullable(); $t->string('status', 24);
$t->unsignedInteger('risk_city_count')->default(0); $t->unsignedInteger('risk_effective_city_count')->default(0);
$t->unsignedInteger('risk_changes')->default(0); $t->unsignedInteger('risk_ips')->default(0); $t->unsignedInteger('risk_reqs')->default(0);
$t->json('risk_effective_cities')->nullable(); $t->json('risk_cities')->nullable(); $t->unsignedBigInteger('risk_first_seen_at')->nullable(); $t->unsignedBigInteger('risk_last_seen_at')->nullable();
$t->unsignedBigInteger('first_detected_at'); $t->unsignedBigInteger('last_detected_at');
$t->unsignedBigInteger('rotated_at')->nullable(); $t->unsignedBigInteger('ready_to_ack_at')->nullable(); $t->unsignedBigInteger('acked_at')->nullable();
$t->unsignedBigInteger('next_attempt_at')->nullable(); $t->unsignedInteger('attempt_count')->default(0); $t->text('last_error')->nullable();
$t->string('rotation_note', 64)->nullable(); $t->unsignedBigInteger('created_at'); $t->unsignedBigInteger('updated_at');
$t->unique(['instance_id', 'token_fingerprint'], 'subgate_risk_task_identity_unique'); $t->index(['status', 'next_attempt_at'], 'subgate_risk_task_due_idx');
$t->index(['instance_id', 'user_id', 'rotated_at'], 'subgate_risk_task_cooldown_idx'); });
if (Schema::hasTable('v2_user')) Schema::table('v2_user', fn (Blueprint $t) => $t->index('token', 'subgate_risk_user_token_idx')); } public function down(): void {
if (Schema::hasTable('v2_user')) Schema::table('v2_user', fn (Blueprint $t) => $t->dropIndex('subgate_risk_user_token_idx'));
Schema::dropIfExists('v2_subgate_risk_tasks'); Schema::dropIfExists('v2_subgate_risk_meta'); Schema::dropIfExists('v2_subgate_risk_secrets'); } };

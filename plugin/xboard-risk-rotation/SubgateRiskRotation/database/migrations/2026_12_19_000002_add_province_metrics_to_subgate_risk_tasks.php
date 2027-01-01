<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration {
    public function up(): void
    {
        Schema::table('v2_subgate_risk_tasks', function (Blueprint $table) {
            $table->unsignedInteger('risk_province_count')->nullable()->after('risk_city_count');
            $table->unsignedInteger('risk_effective_province_count')->nullable()->after('risk_effective_city_count');
            $table->unsignedInteger('risk_province_changes')->nullable()->after('risk_changes');
        });
    }

    public function down(): void
    {
        Schema::table('v2_subgate_risk_tasks', function (Blueprint $table) {
            $table->dropColumn([
                'risk_province_count',
                'risk_effective_province_count',
                'risk_province_changes',
            ]);
        });
    }
};

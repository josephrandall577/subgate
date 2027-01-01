<?php

use Illuminate\Support\Facades\Route;

Route::middleware(['admin'])
    ->prefix('/api/plugin/subgate-risk')
    ->group(function (): void {
        Route::get('/status', 'RiskRotationController@status');
        Route::get('/tasks', 'RiskRotationController@tasks');
        Route::post('/run', 'RiskRotationController@run');
        Route::post('/retry', 'RiskRotationController@retry');
        Route::post('/cleanup', 'RiskRotationController@cleanup');
    });

// XBoard 原生 admin_crud 表格通过 /api/v2/{secure_path} 访问；此路由让侧边栏页面直接可用。
$securePath = trim((string) admin_setting(
    'secure_path',
    admin_setting('frontend_admin_path', hash('crc32b', (string) config('app.key')))
), '/');

Route::middleware(['admin', 'log'])
    ->prefix('/api/v2/' . $securePath . '/plugin/subgate-risk')
    ->group(function (): void {
        Route::get('/crud/tasks', 'RiskRotationController@crudTasks');
        Route::get('/crud/status', 'RiskRotationController@crudStatus');
    });

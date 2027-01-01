# SubGate 风险 Token 自动轮换

该插件把 XBoard 与 SubGate 的机器接口连接起来：定时读取风险列表，按旧 Token 精确查找 XBoard 用户，只轮换订阅 Token，确认旧 Token 在订阅入口失效后再调用 SubGate ack。

默认是**仅记录模式**：会保存风险任务供核对，但不会修改任何用户，也不会发送 ack。显式切换到“自动轮换并确认 ack”后才会实际更换 Token。

风险范围完全由 SubGate 服务端筛选：当前默认是去重后的有效大陆城市 ≥ 5 个，或有效省份 ≥ 3 个；插件只处理服务端返回的 `tokens`，不会自行按城市数或切换次数重新判定。任务表同时记录有效城市/省份数和切换次数供复核。

## 适用版本与边界

- 面向当前 XBoard 的 `v2_user.token` 订阅认证字段。Token 原文区分大小写精确匹配，不按邮箱、UUID 或 JWT 解析。
- 只更新 `v2_user.token` 与 `updated_at`，不会更改登录密码、登录会话、用户 UUID、节点凭据、流量、套餐或封禁状态。
- 一个插件实例对应一个 XBoard 和一个 SubGate。多个 XBoard 若共用同一个 SubGate 风险列表，不能都开启自动 ack，否则某面板中不存在的 Token 可能被提前加入 SubGate 黑名单。
- SubGate 返回 `risk_geo_ready=false`（旧版服务端回退看 `geo_loaded`）时，插件只恢复本地未完成任务，不接收本轮新风险。`risk_geo_ready` 以大陆城市库是否可用为准。
- 新 Token 不继承旧 Token 的风险状态，之后是否再次进入风险列表完全由后续订阅访问日志决定。

## 安装与启用

1. 确保 `plugins/SubgateRiskRotation/` 位于 XBoard 源码或部署目录中；也可以在后台插件页把该目录压缩为 zip 上传。
2. 在 XBoard 管理后台的插件管理页安装并启用“SubGate 风险 Token 自动轮换”。安装时会创建任务、状态与加密密钥表，并给 `v2_user.token` 增加普通索引。
3. 配置 SubGate 后台 Base URL（包含随机隐藏路径，无末尾 `/`）和后台“审计”页生成/轮换的 API Key。跨主机默认必须使用 HTTPS；仅本机回环地址自动允许 HTTP，其他内网明文部署需显式开启 `allow_insecure_http`。
4. 保持 `mode=record_only`，刷新管理后台后从左侧“SubGate 风控任务 → 运行状态”确认最近轮询时间和错误，再从“Token 轮换”进入任务表核对风险任务是否匹配到了预期用户。
5. 确认无误后切换为 `mode=rotate_and_ack`。

插件不依赖外部 cron。任一订阅请求到达 XBoard 时，`client.subscribe.before` 钩子会按节流周期投递 `RunRiskRotationJob` 到 Horizon 的 `default` 队列；打开插件的“运行状态”或“Token 轮换”页面时，也会在响应结束后补一次到期检查。队列连接为 `sync`/`null` 时会在响应结束后直接执行。

如果 XBoard 本身已运行 Laravel scheduler，插件仍会自动注册每分钟任务作为补充；无需额外配置。也可以手动执行一次：

```bash
php artisan subgate-risk:sync --force
```

旧版部署如自行使用 crontab 运行 XBoard 调度器，可继续保留：

```cron
* * * * * cd /path/to/xboard && php artisan schedule:run >> /dev/null 2>&1
```

## 配置项

| 配置 | 默认 | 说明 |
|---|---:|---|
| `subgate_base_url` | 空 | SubGate 后台 Base URL，必须包含隐藏路径 |
| `subgate_api_key` | 空 | 仅用于 `/api/risky` 与 `/api/risky/ack` 的 Bearer Key |
| `allow_insecure_http` | `false` | 是否允许非回环地址使用明文 HTTP（会暴露 API Key） |
| `mode` | `record_only` | `record_only` 只观察；`rotate_and_ack` 才会轮换并 ack |
| `paused` | `false` | 暂停所有后台处理，包括恢复和 ack 重试 |
| `poll_minutes` | `5` | 查询新风险列表的周期 |
| `max_tasks_per_run` | `20` | 每次调度最多处理的任务数（1–200） |
| `user_cooldown_minutes` | `60` | 同一用户完成轮换后的冷却时间，冷却中的任务不会提前 ack |
| `connect_timeout_seconds` | `5` | 连接 SubGate 超时 |
| `request_timeout_seconds` | `30` | SubGate 请求总超时 |
| `retry_base_seconds` | `30` | 失败指数退避基数 |
| `retry_max_seconds` | `1800` | 失败退避上限 |
| `ack_batch_size` | `100` | 每批 ack 的旧 Token 数，最大 100 |
| `retention_days` | `30` | `acked` 与仅记录观察任务的保留时间 |
| `probe_subscription_url` | `false` | 是否再请求 XBoard 实际生成的订阅链接确认旧 Token 返回 `token is error` |

## 持久化状态机与恢复

```text
observed（仅记录）
    ↓ 开启自动轮换
pending → rotated → ready_to_ack → acked
              ↓             ↓
      可恢复重试       ack 可重复重试
```

- 任务以 `(SubGate 实例标识, 旧 Token HMAC 指纹)` 唯一。相同旧 Token 反复出现在风险列表中，只会复用同一任务。
- 旧 Token 用 Laravel `APP_KEY` 加密后持久化，供 ack 重试使用；常规日志、状态接口和任务列表不会返回旧 Token、新 Token、API Key 或隐藏后台路径。`APP_KEY` 变更后既有密文无法恢复，因此升级或迁移时必须保留原 `APP_KEY`。
- `pending` 阶段在一个数据库事务内锁定任务行和精确匹配的用户行，以 `id + 旧 Token` 条件更新新 Token，并同时把任务置为 `rotated`。即使进程在提交后退出，下一次只会继续缓存失效与确认，不会再次生成 Token。
- 如果旧 Token 已匹配不到用户，说明用户可能已自行轮换或上一轮已完成；任务进入 `rotated` 待确认失效，不会改动用户当前的新 Token。匹配到多个用户、解密失败等无法安全判断的情况会置为 `blocked`，不会轮换或 ack。
- `rotated` 阶段清理 XBoard 兼容订阅缓存 `user_subscription_<旧Token>`，重新查询数据库确认旧 Token 不存在。开启 `probe_subscription_url` 后，还会用旧 Token 请求订阅入口，只有收到表示 `token is error` 的 403 才进入 `ready_to_ack`。因此若前面还有 Cloudflare/Nginx 订阅缓存，建议开启该探测并保证 XBoard 服务器能访问自己的订阅域名。
- `ready_to_ack` 阶段调用 SubGate ack。`acked=0` 或超时后都只会重试同一批旧 Token，不会再次轮换用户。
- HTTP 失败、非 JSON、缺字段、`risk_geo_ready=false`、缓存清理失败或旧 Token 仍能访问订阅入口都会保留任务，并按指数退避重试。风险接口超过 200 条时插件会跟随 `next_cursor` 分页，拒绝重复游标并最多读取 100 页。401、400、重定向及格式错误不会当作成功。
- 所有任务操作先恢复已有未完成任务，再查询新风险；即 SubGate 暂时不可用，已经提交的轮换仍会继续验证并尝试 ack。

## 管理接口

日常查看直接使用管理后台侧边栏：

- **SubGate 风控任务 → 运行状态**：显示已配置/运行模式/暂停状态、最近轮询、下次轮询、各阶段任务数和最近错误。若任务表为空，先看这里的“最近错误”。
- **SubGate 风控任务 → Token 轮换**：`status=acked` 表示已完成轮换和 ack，`rotated_at` 是实际更换 Token 的时间。搜索框可输入 `acked`、`rotated`、`blocked` 或用户 ID。

管理后台的登录票据保存在前端 localStorage，并由前端请求自动附加为 `Authorization: Bearer …`。直接在浏览器地址栏打开下面的 API 地址不会携带该请求头，因此会返回 `Unauthorized`；这些接口适合脚本或带管理员 Bearer 票据的请求使用：

- `GET /api/plugin/subgate-risk/status`：配置状态、各阶段任务数量、轮询时间与错误。
- `GET /api/plugin/subgate-risk/tasks?status=pending&limit=100`：查看脱敏后的任务列表。
- `POST /api/plugin/subgate-risk/retry`，请求体 `{"id": 123}`：把 `blocked` 任务重新放回 `pending`，或让其他未完成任务立即重试。
- `POST /api/plugin/subgate-risk/run`：异步入队并返回 HTTP 202；忽略轮询周期执行一次完整流程，仍遵守当前运行模式和暂停开关。
- `POST /api/plugin/subgate-risk/cleanup`：按保留期清理终态任务。

## 运维注意事项

- 先在仅记录模式确认“实际订阅链接中的 Token → SubGate 风险列表 Token → XBoard 用户 Token”三者一致。
- 修改 SubGate Base URL 前，先确认旧地址没有未完成的 `pending`、`rotated`、`ready_to_ack` 或 `blocked` 任务；实例标识由规范化后的 Base URL 派生。
- 多节点部署建议让 XBoard 使用共享缓存（如 Redis）以启用跨节点互斥；即使使用本地缓存，数据库行锁与旧 Token 条件更新仍会阻止双重轮换。
- 风险判定是启发式信号，自动轮换会使用户已导入客户端的旧订阅链接失效。用户需要登录 XBoard 获取新订阅链接。
- 禁用插件会暂停路由、命令和调度，但不会删除任务数据；卸载插件会移除插件表及 `v2_user.token` 索引，请先在仅记录或维护窗口确认。

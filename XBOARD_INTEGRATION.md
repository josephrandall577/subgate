# SubGate → XBoard 自动轮换 Token 插件对接规范

本文面向 **没有 SubGate 源码的 XBoard 插件开发者**。仅凭本文即可实现通过 HTTP 轮询风险 Token、在 XBoard 内轮换订阅 Token、确认处理结果的插件。

SubGate 是订阅请求网关，记录访问来源并识别疑似共享的订阅 Token；XBoard 是用户及订阅 Token 的管理方。**SubGate 不提供 XBoard 用户查询、Token 生成或 Token 重置接口。** 这些操作由插件依据目标 XBoard 版本实现。

## 1. 目标与边界

处理链路：

```text
轮询 SubGate 风险列表
    ↓
以旧订阅 Token 在 XBoard 中精确查找用户
    ↓
在 XBoard 中安全轮换 Token，并完成该版本要求的缓存失效
    ↓
调用 SubGate ack，排除已经失效的旧 Token
```

重要边界：

- 风险结果只是启发式信号，不是确认泄露。运营方应明确开启自动轮换，并接受误报可能性。
- 这里只轮换 **订阅 Token**，不应顺带更改登录密码、登录会话、用户 UUID、节点认证凭据或封禁账户，除非运营方另有明确要求。
- **必须先让旧 Token 在 XBoard 订阅链路上失效，再 ack。** ack 不会重置、不拦截旧 Token。
- XBoard 与 SubGate 无跨系统事务，插件必须有持久化任务状态、幂等和失败恢复机制。
- 不支持以新 Token 继承旧 Token 的风险状态；新 Token 根据后续订阅访问日志重新检测。

## 2. 部署前必须由运营方提供的信息

| 配置 | 示例 / 说明 |
|---|---|
| SubGate Base URL | `http://127.0.0.1:18081/a1b2c3d4e5f60708`，包含隐藏后台路径，无末尾 `/` |
| SubGate API Key | 运营方从后台“审计”页生成/轮换时复制并立即配置；明文只显示一次，不可提供给订阅客户端 |
| XBoard 目标版本 | 明确插件系统、用户模型、订阅校验与缓存实现 |
| 订阅 Token 映射方式 | 确认日志中的 Token 与 XBoard 保存的订阅 Token 相同，未被代理改写 |
| 自动轮换开关 | 推荐先以仅记录模式验证，再启用实际轮换 |
| 轮询周期 | 推荐 5 分钟起步；这不是服务端协议限制 |
| 连接 / 请求超时 | 建议连接超时 5 秒、请求超时 30 秒，大日志量时可调整 |

地址注意：

- Base URL 是 **后台地址**，不是订阅网关地址。SubGate 后台默认监听 `127.0.0.1:18081`。
- 插件不在同一网络命名空间时，`127.0.0.1` 指向插件自身；容器或跨机部署须配置实际可达地址。
- 跨公网访问必须使用 HTTPS 或安全隧道，不要明文传递 API Key；插件默认只允许回环地址使用 HTTP，其他明文部署需显式开启 `allow_insecure_http`。
- 隐藏路径错误可能导致静默断连，而不是返回可读的 404。不要把连接重置解读为“无风险”。

## 3. 当前风险判定规则

同一 Token 在滚动时间窗口内，去重后的**有效中国大陆城市数 ≥ 5 个，或有效省份数 ≥ 3 个**，进入风险列表。满足任一条件即可。

| 配置 | 新安装默认值 | API 返回字段 |
|---|---:|---|
| 时间窗口 | 1440 分钟（24 小时） | `window_min` |
| 有效城市数阈值 | 5 个 | `min_cities` |
| 有效省份数阈值 | 3 个 | `min_provinces` |
| 每城最少请求数 | 2 次 | `min_city_reqs` |
| 每城首末次请求最短跨度 | 10 分钟 | `min_city_span_min` |

“有效城市”须同时满足最少请求数和最短跨度。同城不同 IP 合并统计，不要求请求连续，也不表示用户持续在线；未达到条件的偶发定位不参与城市和省份计数。

- 境外、港澳台、无法定位到城市的来源不计入城市数和省份数。
- 只有已放行、上游返回 2xx 且路径符合规范订阅前缀的请求参与统计；被拦截、非订阅路径和上游失败请求不计入。
- Token 黑名单中的 Token 排除在风险结果之外。
- 省份按城市串推导并去掉“省/市/自治区”等后缀去重；`effective_city_count` 与 `effective_province_count` 是判定依据。
- `changes`（相邻跨市切换次数）和 `province_changes`（相邻跨省切换次数）仅作复核参考，不参与判定；两个城市来回交替不会因切换次数变多而触发。
- 默认规则下：5 个有效城市或 3 个有效省份即可触发；仅 2 个有效城市或 2 个有效省份不会触发。
- 该规则仍可能因 IP 定位问题误报，也可能漏掉同城、低频和短时共享。

**插件不要硬编码 5 城或 3 省，也不要自行重新判定风险。** 服务端返回的 `tokens` 已按当前配置筛选。升级部署可能保留原有阈值，以响应中的 `min_cities`、`min_provinces` 为准。

检测每次基于现存访问日志计算。日志默认保留 5 天；窗口超出日志保留范围时，缺失日志无法参与计算。`geo_loaded=true` 仅表示至少一个定位库已加载；风控必须以 `risk_geo_ready=true` 为准，它表示大陆城市库已加载。旧服务端没有该字段时才回退读取 `geo_loaded`。

### Token 映射前提

SubGate 优先从请求查询参数 `?token=xxx` 提取 Token；没有该参数时，可从路径末段提取至少 16 位、仅含数字、英文字母、`_`、`-` 的 Token。路径末段中的 `&flag=...` 类伪查询串会被截掉。

插件应以响应中的 `token` 原文进行 **区分大小写的精确匹配**，不要把它当作用户 ID、邮箱、UUID 或 JWT 解码使用。上线前用一名测试用户确认：实际订阅链接 → SubGate 记录的 Token → XBoard 用户查询，三者一致。

## 4. HTTP 通用约定

全部接口地址为：

```text
<Base URL>/api/risky
<Base URL>/api/risky/ack
```

请求头：

```http
Authorization: Bearer <API_KEY>
Accept: application/json
```

发送 JSON 请求体时再加：

```http
Content-Type: application/json
```

- Bearer API Key 支持本文的两个接口，不授予其他后台管理接口的访问权限。
- 成功响应为 `application/json`；没有额外的 `data` 或 `success` 包装层。
- 时间为 RFC3339 字符串，可带时区和小数秒；不要假定统一为 UTC。
- 应忽略未知的新增响应字段，但缺少本文必需字段、类型错误或非 JSON 响应应按异常处理。
- Base URL 和 API Key 由管理员配置，不从用户订阅请求中读取。

## 5. 查询风险列表

### 请求

```http
GET <Base URL>/api/risky
Authorization: Bearer <API_KEY>
```

无请求体。支持 `limit`（默认 200、最大 1000）和 `cursor` 分页；必须持续跟随响应中的 `next_cursor`，直到其为 `null`，不能只处理第一页。列表是当前窗口快照，**不是增量事件流**。

```bash
export SUBGATE_BASE_URL='http://127.0.0.1:18081/a1b2c3d4e5f60708'
export SUBGATE_API_KEY='<由运营方提供>'

curl --fail-with-body --connect-timeout 5 --max-time 30 \
  -H "Authorization: Bearer $SUBGATE_API_KEY" \
  "$SUBGATE_BASE_URL/api/risky?limit=200"
```

### 响应：HTTP 200

```json
{
  "window_min": 1440,
  "min_cities": 5,
  "min_provinces": 3,
  "min_city_reqs": 2,
  "min_city_span_min": 10,
  "geo_loaded": true,
  "risk_geo_ready": true,
  "geo_version": 1,
  "generated_at": "2025-01-15T12:00:00+08:00",
  "total": 1,
  "limit": 200,
  "next_cursor": null,
  "tokens": [
    {
      "token": "b67c0722c6530ed44043a106e19868d1",
      "city_count": 5,
      "province_count": 3,
      "effective_city_count": 4,
      "effective_province_count": 3,
      "changes": 5,
      "province_changes": 3,
      "cities": ["广东省 深圳市", "浙江省 杭州市", "江苏省 南京市", "广东省 广州市", "广东省 东莞市"],
      "provinces": ["广东", "浙江", "江苏"],
      "effective_cities": ["广东省 深圳市", "浙江省 杭州市", "江苏省 南京市", "广东省 广州市"],
      "effective_provinces": ["广东", "浙江", "江苏"],
      "ips": 5,
      "reqs": 132,
      "first_ts": "2025-01-14T13:02:11+08:00",
      "last_ts": "2025-01-15T11:58:47+08:00"
    }
  ]
}
```

顶层字段：

| 字段 | 类型 | 含义 |
|---|---|---|
| `window_min` | integer | 当前滚动窗口，单位分钟 |
| `min_cities` | integer | 去重后的有效城市数阈值 |
| `min_provinces` | integer | 去重后的有效省份数阈值 |
| `min_city_reqs` | integer | 每城最少请求数 |
| `min_city_span_min` | integer | 每城首末次请求最短跨度，单位分钟 |
| `geo_loaded` | boolean | 兼容字段：至少一个 GeoIP 库是否加载 |
| `risk_geo_ready` | boolean | 大陆城市库是否就绪；为 false 时停止本轮新风险处理并告警 |
| `geo_version` | integer | 当前进程内 GeoIP 成功替换计数 |
| `generated_at` | string | 本次扫描时间，仅供参考，不可作为事件 ID 或游标 |
| `total` | integer | 当前风险 Token 总数 |
| `limit` | integer | 本页大小 |
| `next_cursor` | string/null | 下一页游标；null 表示末页 |
| `tokens` | array | 本页风险 Token 列表；无结果时为 `[]`，不是 null |

`tokens[]` 字段：

| 字段 | 类型 | 含义 |
|---|---|---|
| `token` | string | **旧订阅 Token 原文**；用于查找 XBoard 用户及发送 ack |
| `city_count` / `province_count` | integer | 原始不同大陆城市数/省份数，仅供参考 |
| `effective_city_count` | integer | 满足每城请求数与跨度的去重有效城市数，是判定依据 |
| `effective_province_count` | integer | 有效城市覆盖到的去重省份数，是判定依据 |
| `changes` | integer | 有效城市请求按时间排序后的相邻跨市切换次数，仅供参考 |
| `province_changes` | integer | 有效城市请求按时间排序后的相邻跨省切换次数，仅供参考 |
| `cities` / `provinces` | string[] | 原始大陆城市/省份，按时间顺序去重，最多 30 个 |
| `effective_cities` / `effective_provinces` | string[] | 有效城市及覆盖到的省份，按时间顺序去重，最多 30 个 |
| `ips` | integer | 参与风险判定的成功订阅请求中，该 Token 的不同 IP 总数 |
| `reqs` | integer | 参与风险判定的成功订阅请求总数（被拦截、非订阅和失败请求不计入） |
| `first_ts` / `last_ts` | string | 窗口内该 Token 的首末次请求时间 |

排序：`effective_city_count` 降序、`effective_province_count` 降序，再按 Token 升序。城市/省份列表截断不影响总计数，**不要用数组长度替代计数字段**。

### 两类“空结果”要区分

正常无结果：

```json
{
  "window_min": 1440,
  "min_cities": 5,
  "min_provinces": 3,
  "min_city_reqs": 2,
  "min_city_span_min": 10,
  "geo_loaded": true,
  "risk_geo_ready": true,
  "geo_version": 1,
  "generated_at": "2025-01-15T12:00:00+08:00",
  "total": 1,
  "limit": 200,
  "next_cursor": null,
  "tokens": []
}
```

定位库未就绪时响应仍可为 HTTP 200，但 `risk_geo_ready=false`、`tokens=[]`（旧服务端为 `geo_loaded=false`）。此时表示无法检测，**不能宣告“没有风险”**。由运营方在 SubGate 后台更新定位库，插件使用此 API Key 不能调用后台库更新接口。

## 6. 确认已处理的旧 Token（ack）

### 请求

```http
POST <Base URL>/api/risky/ack
Authorization: Bearer <API_KEY>
Content-Type: application/json

{"tokens":["b67c0722c6530ed44043a106e19868d1"]}
```

```bash
curl --fail-with-body --connect-timeout 5 --max-time 30 \
  -X POST "$SUBGATE_BASE_URL/api/risky/ack" \
  -H "Authorization: Bearer $SUBGATE_API_KEY" \
  -H 'Content-Type: application/json' \
  -d '{"tokens":["b67c0722c6530ed44043a106e19868d1"]}'
```

| 参数 | 类型 | 必填 | 含义 |
|---|---|---|---|
| `tokens` | string[] | 是 | 非空数组，传入已处理的 **旧 Token**，不传新 Token |

### 响应：HTTP 200

```json
{"acked": 1}
```

`acked` 是本次 **新加入 Token 黑名单的数量**，不是 XBoard 中被重置的用户数量。

- 已在黑名单中的 Token 计 0，重复请求幂等。
- 同批重复 Token 去重；字符串两端空白被去除；空白项忽略。
- `{"tokens":[]}` 或缺少 `tokens` 返回 400；非空数组全为空白项可返回 `{"acked":0}`，插件不应发送这种请求。
- HTTP 200 且 `acked=0` **不是失败**，可能是之前请求已经成功。
- 建议限制每批为 100 个，这是插件侧建议，不是服务端硬性数组数量限制。请求体读取上限为 10 MiB。

### ack 的真实效果

将旧 Token 加入 SubGate 的“Token 黑名单”，备注为处理日期：

1. 此后风险查询和分析统计排除该 Token。
2. SubGate 仍会转发通过其他网关检查的请求；**该黑名单不拦截订阅请求**。
3. 旧 Token 是否真正不可用，取决于 XBoard 是否已经完成轮换及缓存失效。
4. 后台仍可监控谁在拉取旧 Token；管理员删除黑名单条目后恢复检测。
5. ack 不要求 Token 仍出现在当前风险列表，也不校验它是否属于 XBoard。**过早或错误 ack 会掩盖未处理风险。**

## 7. XBoard 侧适配要求

不同 XBoard 版本、分支及插件系统可能不同，本文 **不约定某个固定管理端重置 URL、数据库表名或模型方法名**。开发者必须根据目标版本实现并测试以下适配能力：

| 能力 | 要求 |
|---|---|
| 按旧 Token 查询 | 精确查询真正的订阅认证字段；校验唯一性，存在多匹配时停止该项并告警 |
| Token 生成 | 使用目标版本认可的安全生成方式，保持格式及唯一性约束，禁止可预测随机数 |
| 条件轮换 | 基于旧 Token / 版本号做条件更新，或在事务中锁定用户行；只有当前 Token 仍等于旧值才更新 |
| 缓存失效 | 使用该版本规定的领域服务、事件或缓存清理机制，不能只改数据库而留下旧订阅缓存 |
| 持久化处理记录 | 记录稳定用户标识、旧 Token 的可安全重试表示、任务阶段、重试与错误信息 |
| 验证旧 Token 失效 | 覆盖该部署实际使用的订阅入口和缓存层，不能只验证用户页面显示了新 Token |

如果只能通过 XBoard 管理 API 操作，需自行确认其鉴权、幂等、条件更新和缓存语义。**不具备安全恢复能力的“每次调用都无条件生成新 Token”接口，不应直接用于自动重试。**

## 8. 推荐状态机与幂等策略

以 `(SubGate 实例标识, 旧 Token 指纹)` 建唯一任务键。Token 指纹建议为使用插件私钥计算的 HMAC；ack 重试所需的旧 Token 原文须加密保存，不能只保存不可逆指纹。

建议状态：

```text
pending → rotated → ready_to_ack → acked
             ↓             ↓
          可恢复重试     ack 可重复重试
```

- `pending`：已持久化处理意图，尚未确认 XBoard 轮换成功。
- `rotated`：数据库轮换已提交，等待完成或确认缓存失效，不能再次生成 Token。
- `ready_to_ack`：旧 Token 已确定失效，等待 SubGate 确认。
- `acked`：已收到合法 ack 成功响应，结束任务。

### 推荐单次任务流程（伪代码，不对应某个 XBoard SDK）

```text
取得实例级分布式锁，防止多个 worker 重叠轮询
先恢复已有未完成任务，再查询新风险

分页 GET /api/risky?limit=200，跟随 next_cursor 直到 null
失败、游标重复或响应不合法：记录错误，停止接收本轮新任务
risk_geo_ready=false（旧服务端回退 geo_loaded=false）：告警，停止接收本轮新任务

逐个处理返回的旧 Token：
    通过唯一键创建或读取持久化任务，取得任务锁
    若任务已 acked：跳过

    若任务为 pending：
        在 XBoard 数据库事务内：
            锁定任务及匹配用户，重新核对旧 Token
            若唯一用户的当前 Token 仍为旧值：
                安全生成新 Token 并条件更新用户
                将任务标记为 rotated，记录稳定用户标识
                轮换与任务状态必须同事务提交
            若确认旧 Token 已不存在：
                记录为待确认失效，不执行第二次轮换
            若查询失败、多匹配或无法确认：
                停止该任务，不 ack

    若任务为 rotated 或旧 Token 已不存在：
        完成可重试的缓存失效及必要验证
        仅当旧 Token 确实不能再获取订阅时，标记 ready_to_ack

    对 ready_to_ack 的旧 Token 调用 POST /api/risky/ack
    只有收到 HTTP 200 且 acked 为非负整数时，标记 acked
    失败或超时：保留 ready_to_ack，稍后仅重试 ack
```

适配说明：

- 若任务存储不能与 XBoard 用户数据同事务提交，必须另行设计事务 outbox 或同等恢复机制，不能假设“改库成功后写任务一定成功”。
- 缓存失效通常不能和数据库提交原子化。必须可重试；完成前不进入 `ready_to_ack`。
- “旧 Token 已不存在”可能是用户自行轮换或上轮任务已成功，不能因此轮换该用户当前的新 Token。查询失败不等于不存在；数据库已更新也不等于缓存已失效。
- 对已持久化且明确为 `ready_to_ack` 的任务，即使当前 GeoIP 不可用或本轮 GET 失败，也可独立重试 ack，因为其失效事实已确认。
- 插件应设置可配置的单用户冷却期及每轮处理上限，防止新旧 Token 连续触发时短期反复轮换。被暂缓的任务不能提前 ack；冷却策略由运营方决定，不是 SubGate 协议的一部分。
- 默认只记录模式不得更改 XBoard Token，也不得调用 ack。

## 9. 错误处理与恢复

API 处理的错误通常为：

```json
{"error":"人类可读的错误说明"}
```

| 情况 | 插件动作 |
|---|---|
| 401，凭证缺失或错误 | 告警，检查 Base URL / API Key；不要高频重试 |
| ack 返回 400 | 参数或协议错误，保留任务并告警修正，不能视为成功 |
| 500、代理 502/503、网络错误 | 指数退避并加抖动，保留任务；不要触发重复轮换 |
| GET 超时或非 JSON 响应 | 本轮不创建新轮换任务，排查地址、代理或扫描耗时 |
| ack 超时，结果未知 | 重发同一旧 Token 的 ack；禁止因此再次轮换用户 |
| HTTP 200 但 ack 响应缺少合法 `acked` | 按协议异常保留任务；后续可安全重试 ack |
| XBoard 查询异常 | 不当作 Token 不存在，不 ack |
| 轮换提交后进程崩溃 | 从持久化的 rotated 阶段恢复缓存失效及确认，不再生成新 Token |
| 同一旧 Token 再次出现在列表 | 使用同一任务恢复；风险列表不是一次性投递队列 |

建议退避从 30 秒开始，指数增长到最多 30 分钟并加入随机抖动。具体参数可配置。多项任务中一项失败应隔离，不阻断其他独立任务。

不要假设所有错误都有 JSON 错误体：错误路径可能静默断连，反向代理也可能返回 HTML。HTTP 客户端应限制响应体大小，并禁止或严格限制跨源重定向，避免泄露 API Key。

## 10. 安全、日志与用户体验

- API Key 按后台管理级机密保护，不写入前端、不记录请求头、不进入异常追踪明文。
- Token 本身也是订阅凭据。常规日志只记录掩码或指纹；新 Token 不应出现在插件日志或监控标签中。
- 日志建议包含任务 ID、用户内部 ID、阶段、重试次数、有效城市/省份数、参考切换次数和结果，不输出完整订阅链接。
- 持久化的敏感任务数据加密保存，限制数据库读权限，提供终态记录的保留与清理策略。
- 重置会使用户已导入客户端的旧订阅链接失效。通知用户通过 XBoard 登录页面取得新链接，不在不安全通知渠道中发送完整新链接。
- 推荐提供仅记录模式、手工暂停、待重试任务列表和失败告警，便于运营方控制影响范围。

## 11. 联调验收清单

交付前至少验证以下用例：

- [ ] 可使用正确 Base URL 和 API Key 请求风险列表；错误 Key、缺少作用域的 Key 返回 401；能跟随全部分页游标。
- [ ] 能区分正常 `tokens=[]` 与 `risk_geo_ready=false`（兼容旧版 `geo_loaded=false`）；检测异常会告警。
- [ ] 不自行用 `city_count`、`province_count`、有效计数或截断后的数组长度重新筛选；直接处理服务端已筛选的 `tokens`。
- [ ] 返回旧 Token 能精确匹配测试用户；实际订阅入口上的旧链接最终失效、新链接有效。
- [ ] 轮换不改变其他无关账户凭据，不误处理同名或多匹配用户。
- [ ] 同一旧 Token 重复轮询只轮换一次，并发 worker 不会双重轮换。
- [ ] 数据库提交后、缓存清理前崩溃可恢复，不再次生成新 Token。
- [ ] ack 网络超时后重试不会再次轮换；重复 ack 返回 `acked=0` 也能完成任务。
- [ ] 无法确认旧 Token 已失效时不 ack，用户自行更换 Token 时不再轮换新 Token。
- [ ] API 参数错误、非 JSON、代理错误、XBoard 查询异常均保留可恢复任务。
- [ ] 仅记录模式不修改 Token、不发送 ack；冷却期和单轮处理上限有效。
- [ ] 日志与错误信息无 API Key、完整旧/新 Token 或完整订阅链接。

## 12. 从旧判定接口升级时

本文对应支持有效城市与有效省份去重计数的接口版本。相较旧接口：

- `city_count` 保留为原始城市数，新增 `province_count`、`effective_province_count`、`provinces`、`effective_provinces`。
- 判定依据为 `effective_city_count`（有效城市数）或 `effective_province_count`（有效省份数）；`changes`、`province_changes` 仅供复核，避免两城交替误报。
- 顶层新增 `min_provinces`，保留 `min_cities`；新安装默认为有效城市 5 个或有效省份 3 个。已有部署可能保留之前配置，以响应中的实际阈值和已筛选的 `tokens` 为准。
- 插件读取到缺少 `min_provinces`，或 Token 缺少 `province_count`、`effective_province_count`、`provinces`、`effective_provinces` 的旧响应时，应明确提示版本不匹配并暂停新任务，不静默退回旧逻辑。
- 两个 HTTP 路径、Bearer 鉴权和 ack 的黑名单语义不变。

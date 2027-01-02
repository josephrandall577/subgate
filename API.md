# SubGate API 文档

管理后台的全部 HTTP API 参考。网关（数据面）本身没有 API——它是透明反代，只有过滤链。

开发 XBoard 自动轮换订阅 Token 插件，请阅读独立的 [XBoard 对接规范](XBOARD_INTEGRATION.md)：包含完整机器接口、XBoard 适配要求、幂等状态机及失败恢复，不依赖本仓库源码。

## 目录

- [基础约定](#基础约定)
- [鉴权](#鉴权)
- [机器接口（供外部程序）](#机器接口供外部程序)
  - [GET /api/risky — 风险 Token 列表](#get-apirisky)
  - [POST /api/risky/ack — 确认已处理](#post-apiriskyack)
  - [集成示例：token 自动轮换](#集成示例token-自动轮换)
- [会话接口（管理后台）](#会话接口管理后台)
  - [认证：meta / login / logout](#认证)
  - [日志：logs / export / import / cleanup](#日志)
  - [分析：analysis](#分析)
  - [名单：lists / add / del / import / export](#名单)
  - [设置：settings / password](#设置)
  - [数据库：cloudips / geoip / certinfo](#数据库与证书)
- [数据类型速查](#数据类型速查)

---

## 基础约定

**Base URL**：`http(s)://<后台监听地址>/<panel_path>`

- `panel_path` 为部署时随机生成的隐藏路径，存于 `data/secrets.json`，设置页可见。下文以 `{P}` 代指。
- 后台默认只绑 `127.0.0.1:18081`；外部程序需与 SubGate 同机访问，或经隧道/SSH 转发。
- **隐藏路径之外的任何请求都被静默断连**（TCP 直接关闭，0 字节响应）。请求发出后连接被重置 ≈ 路径写错了。

**请求/响应格式**

- 请求体一律 JSON（`Content-Type: application/json`），除日志导入为原始 JSONL 文本。
- 响应一律 JSON，`Cache-Control: no-store`。
- 时间字段为 Go RFC3339 格式（如 `2025-01-15T08:30:00.123456789+08:00`），时区随服务器。
- 零值时间序列化为 `0001-01-01T00:00:00Z`，语义为"从未发生"。

**错误格式**（所有非 2xx）：

```json
{ "error": "人类可读的错误说明" }
```

| 状态码 | 含义 |
|---|---|
| 400 | 参数错误、Content-Type 不是 `application/json`（原始日志导入除外）或 JSON 格式错误 |
| 401 | 未登录 / 会话过期 / API Key 错误或作用域不足 |
| 403 | 会话写请求的 Origin/CSRF 校验失败 |
| 409 | 设置 Revision 冲突，需重新读取后再提交 |
| 413 | 原始日志导入超过 64MB |
| 429 | 网关限速，或后台登录连续失败进入临时封禁 |
| 500 | 服务端写盘等内部错误 |

---

## 鉴权

两种通道，按接口支持范围使用：

### 1. Bearer API Key（机器接口专用）

```
Authorization: Bearer <api_key>
```

- Key 由首次初始化或后台生成/轮换，格式 `sg_<id>_<secret>`；首次生成的默认 Key 明文只在启动/`-init` 日志中打印一次，后续明文只在生成/轮换响应中出现一次，服务端只存 SHA-256 指纹。
- 作用域：`risky:read` 仅允许 `GET /api/risky`；`risky:ack` 仅允许 `POST /api/risky/ack`。默认/轮换 Key 同时拥有两者，也可通过 `POST /api/apikeys/create` 创建单一作用域 Key。
- 旧版本明文 `api_key` 会在首次启动时自动迁移为哈希记录并清空明文字段，原 Key 继续有效。
- `POST /api/apikeys/rotate` 会撤销全部旧 Key 并返回新默认 Key；轮换后需同步更新外部插件。
- 仅机器接口接受 Bearer；其余管理接口使用会话 Cookie。

### 2. 会话 Cookie（浏览器/全部接口）

- `POST {P}/api/login` 成功后种下 `sgs`（HttpOnly）和 `sgc`（供前端读取的双提交 CSRF Cookie），均 SameSite=Strict、Path=`{P}/`。
- 所有会话写请求必须携带 `X-CSRF-Token: <sgc Cookie 值>`，且 Origin/Referer（存在时）必须与当前 Host 或受信 `X-Forwarded-Host` 一致。
- 有效期 24 小时，每次带 Cookie 的请求自动续期；修改密码后全部会话立即失效。
- 设置 `secure_cookies=true` 后两个 Cookie 增加 `Secure`，并发送 HSTS；管理后台经 HTTPS 隧道访问时应开启。
- 登录按来源限速：15 分钟内连续失败 10 次后封禁 15 分钟，bcrypt 并发受信号量限制。

---

## 机器接口（供外部程序）

### GET /api/risky

风险 Token 列表：时间窗内去重后的**有效中国大陆城市数 ≥ 5 个，或有效省份数 ≥ 3 个**。默认最近 24 小时，每城至少 2 次请求且首末次请求跨度至少 10 分钟。

**判定逻辑**

1. 扫描最近 `risk_window_min` 分钟的访问日志，**只纳入已放行（`block=""`）、上游状态码 2xx、路径符合规范 `sub_path` 的订阅请求**；被拦截、非订阅路径及上游失败请求不计入风险。
2. 每个请求的 IP 经 GeoIP 双库（GeoCN 中国大陆优先 → GeoLite2 全球兜底）解析为城市串。
3. **仅中国大陆城市参与判定**（GeoCN 命中或 GeoLite2 国家码 CN）。境外、港澳台、未知城市（内网 IP、库未命中、仅国家/省级精度）不参与城市和省份统计。
4. 每个大陆城市须同时满足：窗口内请求数 ≥ `risk_city_min_reqs`（默认 2），首末次请求跨度 ≥ `risk_city_min_span_min` 分钟（默认 10），才算**有效城市**。同城不同 IP 合并统计；偶发定位和短时重试不计入有效城市。
5. 对有效城市按去重口径统计：`effective_city_count` ≥ `risk_city_changes`（默认 5），或 `effective_province_count` ≥ `risk_province_changes`（默认 3）即判为风险，满足任一条件即可。省份名去掉“省/市/自治区”等后缀后比较。
6. 有效城市请求按真实时间排序后的相邻切换次数 `changes`、`province_changes` 仅供参考，不参与判定；两城来回交替不会因切换次数增加而误报。
7. **Token 黑名单中的 token 被排除**（这是 ack 机制的基础，见下）。

每次调用基于日志计算，重启不丢、改阈值立即生效。实现先聚合城市，再只对已判为风险的 Token 二次扫描计算参考切换次数，避免把窗口内所有请求事件常驻内存。风险结果支持分页：`limit` 默认 200、最大 1000，`cursor` 使用上一页的 `next_cursor`。

**请求**

```bash
curl -H "Authorization: Bearer <api_key>" http://127.0.0.1:18081/{P}/api/risky
```

**响应 200**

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
  "generated_at": "2025-01-15T12:00:00.000000+08:00",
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
      "first_ts": "2025-01-14T13:02:11.000000+08:00",
      "last_ts": "2025-01-15T11:58:47.000000+08:00"
    }
  ]
}
```

| 字段 | 类型 | 说明 |
|---|---|---|
| `window_min` | int | 当前生效的时间窗（分钟），审计页可改，默认 1440 |
| `min_cities` | int | 有效城市数阈值，默认 5（配置键 `risk_city_changes`，键名保留旧名） |
| `min_provinces` | int | 有效省份数阈值，默认 3（配置键 `risk_province_changes`） |
| `min_city_reqs` | int | 每城最少请求数，默认 2 |
| `min_city_span_min` | int | 每城首末次请求最短跨度（分钟），默认 10 |
| `geo_loaded` | bool | 兼容字段：至少一个 GeoIP 库已加载 |
| `risk_geo_ready` | bool | 风控真正就绪：GeoCN 大陆城市库已加载；为 `false` 时外部程序必须停止接收新风险并告警 |
| `geo_version` | int | 当前进程内 GeoIP 成功替换计数，用于观察刷新 |
| `generated_at` | time | 本次计算时刻 |
| `total` | int | 当前全部风险 Token 数量 |
| `limit` | int | 本页大小（默认 200，最大 1000） |
| `next_cursor` | string/null | 下一页游标；为 null 表示已到末页 |
| `tokens` | array | 按 `effective_city_count` 降序、`effective_province_count` 降序、token 升序；无风险时为 `[]`（不是 null） |
| `tokens[].token` | string | 订阅 token 原文 |
| `tokens[].city_count` | int | 窗口内原始不同大陆城市数（精确值，仅参考） |
| `tokens[].province_count` | int | 窗口内原始不同大陆省份数（精确值，仅参考） |
| `tokens[].effective_city_count` | int | 满足每城请求数和跨度条件的去重有效城市数（**判定依据**） |
| `tokens[].effective_province_count` | int | 有效城市覆盖到的去重省份数（**判定依据**） |
| `tokens[].changes` | int | 有效城市请求按时间排序后的相邻跨市切换次数（仅参考，不参与判定） |
| `tokens[].province_changes` | int | 有效城市请求按时间排序后的相邻跨省切换次数（仅参考，不参与判定） |
| `tokens[].cities` | array | 涉及的境内城市，按时间顺序去重，**最多前 30 个**（`city_count` 不受截断影响） |
| `tokens[].provinces` | array | 涉及的境内省份（去掉行政级别后缀），按时间顺序去重，最多 30 个 |
| `tokens[].effective_cities` | array | 有效城市，按时间顺序去重，最多 30 个；计数不受截断影响 |
| `tokens[].effective_provinces` | array | 有效城市覆盖的省份，按时间顺序去重，最多 30 个 |
| `tokens[].ips` | int | 窗口内独立 IP 数 |
| `tokens[].reqs` | int | 窗口内请求总数 |
| `tokens[].first_ts` / `last_ts` | time | 窗口内该 token 首末次请求时间 |

**城市串格式**（同时是城市去重比较的键）：

| 来源 | 示例 | 参与判定 |
|---|---|---|
| GeoCN（中国大陆） | `广东省 深圳市`、`上海市`（直辖市只有一段） | 是 |
| GeoLite2 大陆 IP（GeoCN 未收录时） | `中国 浙江 杭州` | 是（国家码 CN） |
| GeoLite2 境外/港澳台 | `美国 加利福尼亚州 洛杉矶`、`香港 香港` | 否（代理出口，仅日志城市列展示） |
| 区划表未收录的罕见码 | `湖北省 4290`（省名+市级码前缀，键依然稳定） | 是 |

同一 IP 在同一库版本下解析结果恒定，不会自己"漂"；两库对同一城市的写法不同，但单个 IP 只会命中一个库，不产生跨库误报。

### POST /api/risky/ack

确认风险 token 已在程序侧处理（重置/轮换）。**处理后必须调用**，否则该 token 会永远留在风险列表里——泄露的客户端在重置后仍会持续拉取旧 token，它不会自然滑出时间窗。

**实现语义**：把 token 加入 Token 黑名单（备注 `风险已处理 <日期>`）。黑名单仅监控不拦截，效果：

- `/api/risky` 与分析统计永久排除该 token；
- 后台「Token黑名单」页可持续观察谁还在拉取死链接（泄露源监控）;
- 在后台手动删除该黑名单条目 = 恢复对该 token 的检测。

**请求**

```bash
curl -X POST http://127.0.0.1:18081/{P}/api/risky/ack \
  -H "Authorization: Bearer <api_key>" \
  -H "Content-Type: application/json" \
  -d '{"tokens": ["b67c0722c6530ed44043a106e19868d1", "550e8400e29b41d4a716446655440000"]}'
```

| 字段 | 类型 | 必填 | 说明 |
|---|---|---|---|
| `tokens` | []string | 是 | 1–1000 项；空白项被忽略；单项最多 512 字节 |

**响应 200**

```json
{ "acked": 2 }
```

`acked` = 本次新加入黑名单的数量。重复 ack 已在黑名单中的 token 不报错、计 0（幂等，程序可放心重试）。

**响应 400**：`tokens` 缺失或为空数组。

### 集成示例：token 自动轮换

```python
import requests

BASE = "http://127.0.0.1:18081/xxxxxxxxxxxxxxxx"   # {P}
H = {"Authorization": "Bearer <api_key>"}

def poll():
    cursor = None
    done = []
    while True:
        params = {"limit": 200}
        if cursor:
            params["cursor"] = cursor
        r = requests.get(f"{BASE}/api/risky", headers=H, params=params, timeout=30)
        r.raise_for_status()
        data = r.json()
        if not data.get("risk_geo_ready", data.get("geo_loaded")):
            return  # 大陆城市库未就绪，跳过本轮
        for t in data["tokens"]:
            if reset_token_in_panel(t["token"]):   # 面板侧逻辑；token 不存在也算成功
                done.append(t["token"])
        cursor = data.get("next_cursor")
        if not cursor:
            break
    if done:
        requests.post(f"{BASE}/api/risky/ack", headers=H,
                      json={"tokens": done[:1000]}, timeout=30).raise_for_status()
```

建议：

- 轮询间隔任意（分钟级即可），无需 ≤ 时间窗——ack 后不依赖窗口滑出。
- 面板侧"token 已不存在"应视为处理成功并照常 ack（可能是用户自己已换 token）。
- 阈值调优：默认「24 小时 / 有效城市 5 个或有效省份 3 个 / 每城至少 2 次且跨度至少 10 分钟」。两城交替不会因切换次数增加而触发。仍有误报时可提高城市/省份阈值或每城条件；代价是更容易漏掉低频共享。结合 `effective_cities` / `effective_provinces` / `changes` / `province_changes` / `ips` / `reqs` 人工复核后再重置，风险提示不自动封禁。

---

## 会话接口（管理后台）

以下接口仅接受会话 Cookie（Bearer 无效）。均挂在 `{P}/api/` 下。

### 认证

#### GET /api/meta（无需鉴权）

```json
{ "title": "SubGate" }
```

后台标题，供登录页展示。

#### POST /api/login（无需鉴权）

```json
{ "user": "admin", "pass": "secret" }
```

成功：`{"ok":true}` + `Set-Cookie: sgs=...; sgc=...`。失败：401（延迟 600ms）；连续失败触发 429 与 `Retry-After`。Content-Type 必须是 `application/json`。

#### POST /api/logout

`{}` → `{"ok":true}`，销毁当前会话。

### 日志

#### GET /api/logs

查询访问日志。所有参数可选：

| 参数 | 说明 |
|---|---|
| `range` | `today`（默认）或 `all`（全部留存文件） |
| `ip` | IP 子串匹配 |
| `status` | 精确状态码；`0` = 静默断连 |
| `token` | Token 子串匹配 |
| `ua` | UA 子串匹配（大小写不敏感） |
| `subonly` | `1` = 只看订阅路径请求 |
| `block` | `1` = 只看被拦截请求 |
| `limit` | 每页条数，默认 500，上限 5000 |
| `cursor` | 分页游标；传上一页响应中的 `next_cursor` 获取更早记录，不传则从最新记录开始 |

响应（最新在前，`total` 为匹配总数）：

```json
{ "entries": [ {
  "ts": "2025-01-15T11:58:47.12+08:00",
  "ip": "119.147.10.1",
  "method": "GET",
  "path": "/api/v1/client/subscribe?token=b67c…",
  "status": 200,
  "bytes": 4096,
  "ua": "Clash/1.0",
  "token": "b67c0722c6530ed44043a106e19868d1",
  "block": "IP黑名单",
  "city": "广东省 深圳市"
} ], "total": 1, "next_cursor": null }
```

- `next_cursor` 非空时表示还有更早记录；请求下一页时原样回传 `cursor`。
- `token`、`block`、`city` 为空时省略。`block` 非空 = 该请求被拦截及其原因。
- `city` 为**查询时**实时用当前 GeoIP 库标注，不落盘——换库后历史日志的城市自动跟着变。

#### GET /api/logs/export?range=today|all

返回 JSONL 文件下载（`Content-Disposition: attachment`），内容为原始日志行（无 `city`）。

#### POST /api/logs/import

请求体为**原始 JSONL 文本**（非 JSON 对象），上限 64MB。所有时间戳先转换到服务器本地时区，再按天归档、整行去重、按时间重排；`city` 字段不会落盘。字段超长会截断，单日容量不足时返回错误而不是部分导入。

```json
{ "added": 1234 }
```

#### POST /api/logs/cleanup

```json
{ "days": 30 }
```

“保留 N 天”包含今天：`days=5` 删除第 6 个日历日及更早文件 → `{"removed": 3}`。`days < 1` 报 400。另有每小时自动清理（按设置页“日志保留天数”），并按总容量上限淘汰最旧文件。

### 分析

#### GET /api/analysis

今日日志聚合统计。Token 黑名单从 Token 维度统计中排除（Total/Hourly/IP 维度仍计入）。

```json
{
  "total": 12345, "blocked": 678, "uniq_ips": 456,
  "hourly": [ { "total": 100, "blocked": 5 }, "…共24项" ],
  "top_ips":    [ { "key": "1.2.3.4", "count": 99 } ],
  "top_tokens": [ { "key": "b67c…", "count": 88 } ],
  "susp_ua":    [ { "key": "curl/8.0", "count": 77 } ],
  "susp_tokens": [ { "token": "b67c…", "ip_count": 5, "reqs": 120 } ],
  "susp_ips":    [ { "ip": "1.2.3.4", "token_count": 4, "reqs": 60 } ]
}
```

- `top_*`/`susp_ua` 各取前 20；`susp_tokens`/`susp_ips` 各取前 50。
- `susp_tokens`：今日拉取 IP 数 ≥ `susp_token_ips` 阈值（多 IP 共享，疑似泄露——与 `/api/risky` 的城市漂移检测互补）。
- `susp_ips`：今日拉取 token 数 ≥ `susp_ip_tokens` 阈值（疑似扫号）。

### 名单

五个名单：`ip_whitelist`、`ip_blacklist`、`ua_ban`、`ua_allow`、`token_blacklist`。

#### GET /api/lists

```json
{
  "ip_whitelist": [ { "value": "1.2.3.4", "remark": "家宽" } ],
  "ip_blacklist": [ { "value": "55.0.0.0/8", "remark": "", "cloud": "阿里云" } ],
  "ua_ban":       [ { "value": "evilbot" } ],
  "ua_allow":     [ { "value": "clash" } ],
  "token_blacklist": [ {
    "value": "b67c…", "remark": "风险已处理 2025-01-15",
    "stats": [ { "key": "1.2.3.4", "count": 17 } ]
  } ]
}
```

- `ip_blacklist[].cloud`：该 IP/CIDR 命中的云厂商（辅助标注）。
- `token_blacklist[].stats`：今日该 token 被哪些 IP 拉取了几次（前 20）——ack 后的泄露源监控就看这里。

#### POST /api/lists/add

```json
{ "list": "token_blacklist", "value": "b67c…", "remark": "手动加黑" }
```

→ `{"ok":true}`。`value` 自动去首尾空白；IP 名单校验 IP/CIDR 格式；**已存在的 value 更新备注**（不重复）。改动立即热生效。

#### POST /api/lists/del

```json
{ "list": "token_blacklist", "value": "b67c…" }
```

→ `{"ok":true}`。删除不存在的值不报错。

#### POST /api/lists/import（仅 IP 两个名单）

```json
{ "list": "ip_blacklist", "text": "1.2.3.4,某机房\n5.6.0.0/16 扫描段\n# 注释行" }
```

每行 `值[,备注]` 或 `值 备注`；非法/重复跳过 → `{"added":2,"skipped":1}`。

#### GET /api/lists/export?list=ip_blacklist

文本文件下载，每行 `值,备注` 或 `值`。

### 设置

#### GET /api/settings

```json
{
  "upstream": "https://backend.example.com",
  "sub_path": "/api/v1/client/subscribe",
  "gateway_addr": ":18080",
  "admin_addr": "127.0.0.1:18081",
  "panel_title": "SubGate",
  "real_ip_header": "CF-Connecting-IP",
  "trusted_proxies": ["127.0.0.0/8", "::1/128"],
  "rate_per_min": 20, "rate_burst": 5,
  "susp_token_ips": 3, "susp_ip_tokens": 3,
  "risk_window_min": 1440, "risk_city_changes": 5, "risk_province_changes": 3,
  "risk_city_min_reqs": 2, "risk_city_min_span_min": 10,
  "geo_cn_url": "https://github.com/ljxi/GeoCN/releases/download/v26.4.19/GeoCN.mmdb",
  "geo_cn_sha256": "9d81ae1a050ab53011821739654735c2f6dd49a91903ba2ceacc30af58df3682",
  "geo_db_url": "https://github.com/P3TERX/GeoLite.mmdb/releases/download/2026.12.31/GeoLite2-City.mmdb",
  "geo_db_sha256": "7d31a83471076c7fa2c2bdd9304e6bb340fc748b79f749074a5ba16ff2587c31",
  "revision": 12,
  "log_retain_days": 5, "log_max_mb_per_day": 256, "log_max_total_mb": 1024,
  "secure_cookies": false,
  "api_keys": [ { "id": "…", "name": "default", "scopes": ["risky:read", "risky:ack"], "created_at": "…", "last_used_at": "…" } ],
  "cert_domain": "sub.example.com",
  "asn_url_template": "https://raw.githubusercontent.com/ipverse/asn-ip/40ffa5748c259b53601693136b2c0c2edeab875e/as/%d/%s",
  "user": "admin",
  "panel_path": "xxxxxxxxxxxxxxxx"
}
```

注：`risk_city_changes` 与 `risk_province_changes` 是历史配置键名，实际语义分别为有效城市数阈值和有效省份数阈值。旧配置升级保留已有 `risk_city_changes`，自动补齐缺失的 `risk_province_changes=3` 与每城条件（2 次 / 10 分钟）；新安装默认为有效城市 5 个、有效省份 3 个。

#### PATCH /api/settings（推荐）与 POST /api/settings（兼容）

两个路径都接受**部分字段更新**；未提交字段保持现值。`PATCH` 应提交从 GET 得到的 `revision`，服务端原子校验并在成功后递增；版本不一致返回 409，避免多个标签页并发保存互相覆盖。旧客户端可省略 `revision`，但失去乐观锁保护。`user`/`panel_path`/`api_keys` 只读，不在更新字段内。

新增可配置项：

- `log_max_mb_per_day`：单日访问日志上限，默认 256MB；达到后丢弃新日志并增加 `dropped` 计数。
- `log_max_total_mb`：日志目录总上限，默认 1024MB，必须不小于单日上限；超限时淘汰最旧日文件。
- `secure_cookies`：HTTPS 隧道下为会话/CSRF Cookie 加 `Secure` 并发送 HSTS。

校验规则（不过 → 400）：

- `upstream` 为空或为 `http(s)://host[:port]`，不能含用户信息或片段；`sub_path` 必须为规范绝对路径
- `trusted_proxies` 每项须为合法 IP/CIDR
- `rate_per_min` > 0；`rate_burst`、`susp_token_ips`、`susp_ip_tokens`、`risk_window_min`、`risk_city_changes`、`risk_province_changes`、`risk_city_min_reqs`、`risk_city_min_span_min`、`log_retain_days`、`log_max_mb_per_day` ≥ 1
- 每城最短活跃跨度必须小于风险窗口；日志总上限不能小于单日上限
- `gateway_addr`/`admin_addr` 须为合法 `host:port` 或 `:port`
- Geo/ASN 数据源须为合法 http(s) URL；ASN 模板须包含 `%d` 和 `%s`
- `geo_cn_sha256` / `geo_db_sha256` 可为空或 64 位十六进制；非空时下载后、mmdb 校验前比对 SHA-256，不匹配保留旧库

响应：`{"ok":true,"restart_needed":false,"revision":13}`。`restart_needed=true` 表示监听地址有改动，需重启进程；其余改动写盘成功后立即热生效。写盘失败时内存配置和网关规则不会改变。

#### API Key 管理

- `POST /api/apikeys/create`：`{"name":"xboard","scopes":["risky:read","risky:ack"]}` → 返回只显示一次的 `key`、脱敏 `record` 和 `api_keys`。
- `POST /api/apikeys/rotate`：`{}` → 撤销全部旧 Key，返回新的默认读写 Key（明文只显示一次）。
- `POST /api/apikeys/revoke`：`{"id":"…"}` → 撤销指定 Key。

#### GET /api/health

返回配置 Revision、日志 `dropped`/`write_errors`/容量上限、GeoIP 各库状态及 `risk_ready`、云网段刷新状态与加载/写盘错误，适合外部监控。

#### POST /api/password

```json
{ "user": "admin", "pass": "至少8位" }
```

→ `{"ok":true}`，全部会话立即失效（含当前），需重新登录。

### 数据库与证书

#### GET /api/cloudips

```json
{ "providers": [ { "key": "aliyun", "name": "阿里云", "count": 1234,
                   "fetched": "2025-01-10T00:00:00+08:00", "err": "" } ] }
```

`fetched` 为零值时间 = 从未获取。`err` 非空 = 上次刷新失败（保留旧数据）；`running=true` 表示后台刷新进行中。GET 还返回 `load_error`、`save_error`。

#### POST /api/cloudips/refresh

立即返回 `{"started":true,"running":true,"providers":[...]}`。刷新在后台执行，已有任务时 `started=false` 并复用；响应超过 8MB、空数据或任一文件失败均保留对应厂商旧数据。

#### GET /api/geoip

```json
{ "dbs": [
  { "name": "GeoCN（中国大陆）",    "loaded": true, "type": "GeoCN",
    "size": 9034837,  "mtime": "2025-01-14T03:00:00+08:00" },
  { "name": "GeoLite2-City（全球）", "loaded": true, "type": "GeoLite2-City",
    "size": 65121293, "mtime": "2025-01-14T03:01:10+08:00", "err": "" }
] }
```

`loaded=false` 且 `err` 为空 = 尚未下载过；`running=true` 表示刷新中。`geo_loaded` 兼容表示任一库 loaded；`risk_ready` 只有 GeoCN 大陆城市库 loaded 时才为 true。

#### POST /api/geoip/refresh

立即返回 `{"started":true,"running":true,"dbs":[...],"risk_ready":...}`。两库在后台顺序下载并做可选 SHA-256、mmdb 结构校验、原子替换；单库失败保留旧数据，错误写入对应 `err`。库另有自动更新：启动时缺失或超 7 天则下载，之后每 12 小时检查。

#### GET /api/certinfo

对设置的 `cert_domain` 发起 TLS 握手读取证书（CF 场景读到的是边缘证书）：

```json
{ "domain": "sub.example.com", "issuer": "WE1",
  "not_after": "2025-04-01T00:00:00Z", "days_left": 76 }
```

未配置域名或握手失败：`{"error":"…"}`（状态码仍 200）。

---

## 数据类型速查

**LogEntry**（日志条目，JSONL 落盘格式）

| 字段 | 类型 | 说明 |
|---|---|---|
| `ts` | time | 请求时刻 |
| `ip` | string | 客户端真实 IP（经受信代理头还原） |
| `method` / `path` | string | 请求方法与完整路径（含查询串，含 token） |
| `status` | int | 响应状态码；`0` = 静默断连 |
| `bytes` | int | 响应字节数 |
| `ua` | string | User-Agent |
| `token` | string | 提取的订阅 token（查询参数 `token` 优先，否则路径末段 ≥16 位字母数字`-_`），可省略 |
| `block` | string | 拦截原因（`IP黑名单`/`云厂商IP:阿里云`/`内置UA规则`/`UA黑名单`/`空UA`/`非订阅路径`/`限速`），放行时省略 |
| `city` | string | 仅查询响应携带，不落盘 |

**Token 提取规则**（决定 risky/analysis 的统计口径）：`?token=xxx` 查询参数优先；否则取路径末段且须匹配 `^[0-9A-Za-z_-]{16,}$`；`/TOKEN&flag=meta` 形态的伪查询串会被截掉。

**时间窗与日志保留的关系**：风险检测最多只能看到仍留存的日志。`risk_window_min` 若大于 `log_retain_days`（默认 5 天）× 1440，超出部分无数据可扫。

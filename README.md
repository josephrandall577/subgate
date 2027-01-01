# SubGate — 订阅反代网关

订阅链接的"反向代理防火墙"。单个 Go 二进制同时提供两个监听：**网关**（数据面，过滤链+反代）与**管理后台**（控制面，隐藏路径）。无数据库，全部文件存储于 `data/`。

## 快速开始

服务器上一条命令（从 GitHub 取源码 → 交互配置 → Docker 镜像内编译 → 启动容器 → 健康检查 → 打印访问信息）。依赖 git 与 Docker；**不会静默安装 Docker**，只有显式设置 `SUBGATE_INSTALL_DOCKER=1` 才会调用 get.docker.com：

```bash
curl -fsSL https://raw.githubusercontent.com/josephrandall577/subgate/main/deploy.sh | bash
```

源码默认落在 `~/subgate`（可用 `SUBGATE_DIR=/opt/subgate` 覆盖；`SUBGATE_REF` 指定分支/标签；`SUBGATE_EXPECTED_COMMIT` 可校验完整提交号）。更新会拒绝覆盖有未提交改动的已跟踪文件。
随机管理员密码与后台路径打印在末尾并存入 `data/deploy-info.txt`。首次安装还会打印一次默认 API Key 明文（服务端只保存 SHA-256 指纹）；请立即记录，遗失后可在后台“审计”页轮换。

后续更新：`cd ~/subgate && ./update.sh`（拉新代码→构建候选镜像→备份配置→切换→真实健康检查；失败自动回滚旧镜像，`data/` 内机密与配置保留）。

手动运行：`go build -o subgate . && ./subgate -data data`（首次启动自动生成管理员密码、后台路径和默认 API Key 并打印，API Key 明文仅显示一次）。

## Cloudflare Tunnel 部署（推荐场景）

1. Zero Trust 里将订阅域名指向 `http://localhost:18080`（网关端口）。
2. 设置中"真实IP头"保持默认 `CF-Connecting-IP`，"受信代理网段"保持 `127.0.0.0/8,::1/128`（cloudflared 从本机回源）。
3. 管理后台只绑 `127.0.0.1`，通过第二条隧道或 SSH 端口转发访问 `http://127.0.0.1:18081/<随机路径>/`。

## 过滤链（命中即短路）

真实IP还原 → **IP白名单（命中直接反代，架构上最高优先级）** → IP黑名单 → 云厂商IP（阿里/腾讯/华为/字节/GCP/AWS/Azure/DO/UCloud/Vultr，ASN 数据源默认固定到 ipverse 提交，每7天重新校验下载，失败保留旧数据）→ UA四层（白名单豁免 > 空UA拦截 > 内置规则 > 自定义封禁）→ 非订阅路径 → 按IP限速（默认 20次/分，突发5）→ 反代上游。

## 语义决策（按需求文档四点明确）

- **拦截响应策略**：HTTP/1 关闭连接，HTTP/2 使用流中止；两种情况均不写响应字节。仅限速返回 429。
- **Token黑名单 = 仅监控**：只从分析统计中排除并记录"今日被哪些IP拉取"，**不拦截**，UI 已注明。
- **白名单最高优先**：代码结构上先判白名单直达反代，不依赖拦截顺序。
- **云IP库刷新失败**：按厂商原子替换，任一厂商抓取失败则保留其旧网段。

## 风险Token API（供外部程序轮询）

完整接口参考见 [API.md](API.md)（含全部后台 API）。开发 XBoard 自动轮换插件请使用独立的 [XBoard 对接规范](XBOARD_INTEGRATION.md)，无需阅读本仓库源码。

判定：只统计**已放行、上游返回 2xx、路径符合规范订阅前缀**的请求，再过滤出**有效中国大陆城市**（每城至少 2 次请求且首末次请求跨度至少 10 分钟），再按去重口径统计有效城市数与有效省份数。默认最近 **24 小时：有效城市 ≥ 5 个，或有效省份 ≥ 3 个** 即判为风险；满足任一条件即可。被拦截、非订阅路径、上游失败、境外/港澳台、未知城市及未满足每城条件的偶发定位均不计入。两城来回切换不会因切换次数增加而误报；切换次数仅作为复核参考。Token 黑名单排除。窗口、城市/省份阈值、每城条件和库地址均在后台“审计”页可改；基于日志实时计算，无额外状态，重启不丢。风险只是提示，不自动封禁。

旧配置升级保留已有 `risk_city_changes`，自动补齐 `risk_province_changes=3` 与每城条件（2 次 / 10 分钟）；新安装默认有效城市 5 个、有效省份 3 个。

```bash
curl -H "Authorization: Bearer <api_key>" https://后台地址/<后台路径>/api/risky
# 首次安装的默认 API Key 在初始化时打印一次；之后只在后台“审计”页生成/轮换时显示一次，服务端仅存 SHA-256 指纹；会话 Cookie 也可访问

# 程序侧重置 token 后确认，后续 /api/risky 不再返回该 token：
curl -X POST -H "Authorization: Bearer <api_key>" -H "Content-Type: application/json" \
  -d '{"tokens":["<token1>","<token2>"]}' https://后台地址/<后台路径>/api/risky/ack
```

响应：

```json
{"window_min":1440,"min_cities":5,"min_provinces":3,"min_city_reqs":2,"min_city_span_min":10,
 "geo_loaded":true,"risk_geo_ready":true,"total":1,"limit":200,"next_cursor":null,"generated_at":"…",
 "tokens":[{"token":"…","city_count":5,"effective_city_count":5,"effective_province_count":3,"effective_cities":["广东省 深圳市","河南省 郑州市","上海市","浙江省 杭州市","江苏省 南京市"],"changes":17,"ips":5,"reqs":27,"first_ts":"…","last_ts":"…"}]}
```

推荐流程：轮询 `/api/risky` → 程序侧重置 → `POST /api/risky/ack`。ack 将 token 加入 Token 黑名单（仅监控不拦截）：泄露客户端重置后仍会持续拉取旧 token，它不会自行消失，入黑名单后永久排除于风险列表与分析统计，且可在后台“Token黑名单”页观察谁还在拉取死链接；手动移除即恢复检测。不调 ack 也可：调用方自行按“token 已不存在则跳过”去重（但旧 token 会一直占着风险列表）。

## XBoard 自动轮换插件

仓库提供可直接上传的独立 XBoard 插件包：[dist/subgate-risk-rotation-1.4.0.zip](dist/subgate-risk-rotation-1.4.0.zip)（校验文件同名 `.sha256`）；可审计源码位于 `plugin/xboard-risk-rotation/`，并有独立 PHP 测试。1.4.0 会跟随风险 API 的 `next_cursor` 分页，并以 `risk_geo_ready` 判断风控是否可用。在 XBoard 后台“插件管理”上传、安装并启用即可，无需修改 XBoard 核心源码或重新编译；数据库迁移、管理接口、侧边栏状态/任务表和自动触发均由插件注册。

插件默认处于“仅记录”模式，不会修改 Token 或发送 ack。先填写 SubGate 后台 Base URL 与 API Key，核对识别出的风险任务无误后，再切换为“自动轮换并确认 ack”。完整配置与恢复机制见插件包内的 `README.md`。

GeoIP 双库：[GeoCN](https://github.com/ljxi/GeoCN)（中国大陆城市级精度，优先查）+ [GeoLite2-City 镜像](https://github.com/P3TERX/GeoLite.mmdb)（境外兑底），默认固定到具体 release 与 SHA-256，每7天重新校验/下载，失败保留旧库；升级时同时改 URL 与摘要；日志页城市列为查询时实时标注，不落盘。手动刷新在后台异步执行，支持防重入和状态查询。`risk_geo_ready` 只在大陆城市库加载时为 true；`geo_loaded` 仍表示任一库加载。

## 文件布局

```text
data/secrets.json     部署期机密（账号、bcrypt密码、随机后台路径、API Key 哈希）— 升级不覆盖
data/config.json      运行期配置（上游、名单、UA规则、限速、风险阈值…）— 后台改动立即热生效
data/cloud_ips.json   云厂商CIDR缓存
data/geocn.mmdb       GeoCN 中国城市库（自动下载/更新）
data/geocity.mmdb     GeoLite2-City 全球库（自动下载/更新）
data/logs/access-YYYY-MM-DD.jsonl   按天访问日志（默认保留5天；单日/总目录容量、字段长度均有上限）
data/backups/         部署/更新前的 config.json 与 secrets.json 备份
```

其余说明：Token 优先从查询参数 `token` 提取，否则取路径末段（`/prefix/TOKEN` 形态，须为≥16位字母数字`-_`）；X-Forwarded-For 会从右向左跳过受信代理；单值代理头取最后一个值。只有直连来源属于受信网段时才信任真实 IP 与 X-Forwarded-Proto；上游 DNS 依赖 Go 新建连接时的自然重解析（空闲连接 90s 回收）；证书到期信息通过对"证书监控域名"发起 TLS 握手获取（CF 场景查的即边缘证书）；自动申请证书未实现——CF Tunnel 场景 TLS 由 Cloudflare 终结，无需本机证书。

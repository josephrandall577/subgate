#!/usr/bin/env bash
# SubGate 一键部署：获取源码 → 交互配置 → 容器内构建 → 生成机密/配置 → 启动 → 健康检查。
# 更新代码默认只接受干净工作区；不会自动安装 Docker，除非显式设置 SUBGATE_INSTALL_DOCKER=1。
set -euo pipefail

REPO=${SUBGATE_REPO:-https://github.com/josephrandall577/subgate.git}
REF=${SUBGATE_REF:-main}
DIR=${SUBGATE_DIR:-$HOME/subgate}
DATA=data

command -v git >/dev/null || { echo "需要 git"; exit 1; }
if ! command -v docker >/dev/null; then
  if [ "${SUBGATE_INSTALL_DOCKER:-0}" = "1" ]; then
    echo "== 按显式授权安装 Docker（get.docker.com）…"
    curl -fsSL https://get.docker.com | sh
  else
    echo "未找到 Docker。请先按发行版文档安装；如确实希望脚本调用 get.docker.com，请设置 SUBGATE_INSTALL_DOCKER=1。" >&2
    exit 1
  fi
fi

verify_expected_commit() {
  if [ -n "${SUBGATE_EXPECTED_COMMIT:-}" ]; then
    local got
    got=$(git rev-parse HEAD)
    if [ "$got" != "$SUBGATE_EXPECTED_COMMIT" ]; then
      echo "提交校验失败：期望 $SUBGATE_EXPECTED_COMMIT，实际 $got" >&2
      exit 1
    fi
  fi
}

require_clean_repo() {
  local repo=$1
  if [ -n "$(git -C "$repo" status --porcelain --untracked-files=no)" ]; then
    if [ "${SUBGATE_ALLOW_DIRTY:-0}" = "1" ]; then
      echo "== 检测到已跟踪文件有本地修改，SUBGATE_ALLOW_DIRTY=1，跳过更新"
      return 1
    fi
    echo "源码目录存在未提交修改：$repo。请提交/暂存后再更新，或显式设置 SUBGATE_ALLOW_DIRTY=1 使用当前代码。" >&2
    exit 1
  fi
  return 0
}

if [ -z "${SUBGATE_REEXEC:-}" ]; then
  SELF=${BASH_SOURCE[0]:-}
  SELFDIR=""
  [ -n "$SELF" ] && [ -f "$SELF" ] && SELFDIR=$(cd "$(dirname "$SELF")" && pwd)
  SKIP_UPDATE=0

  if [ -n "$SELFDIR" ] && [ -d "$SELFDIR/.git" ] && grep -q '^module subgate' "$SELFDIR/go.mod" 2>/dev/null; then
    echo "== 本地源码目录 ${SELFDIR}"
    cd "$SELFDIR"
    if require_clean_repo "$SELFDIR"; then
      git pull --ff-only
      verify_expected_commit
    else
      SKIP_UPDATE=1
    fi
  elif [ -d "$DIR/.git" ]; then
    echo "== 更新已有源码 $DIR"
    cd "$DIR"
    if require_clean_repo "$DIR"; then
      git fetch --depth 1 origin "$REF"
      git reset --hard FETCH_HEAD
      verify_expected_commit
    else
      SKIP_UPDATE=1
    fi
  else
    echo "== 从 $REPO 获取源码到 $DIR"
    git clone --depth 1 --branch "$REF" "$REPO" "$DIR"
    cd "$DIR"
    verify_expected_commit
  fi
  echo "   代码版本: $(git rev-parse --short HEAD)"
  [ "$SKIP_UPDATE" = "1" ] || true
  SUBGATE_REEXEC=1 exec bash "$(pwd)/deploy.sh"
fi

cd "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if { : </dev/tty; } 2>/dev/null; then TTY=/dev/tty; else
  TTY=""
  echo "== 非交互环境：所有选项使用默认值（部署后可在后台设置页修正）"
fi
ask() {
  local v=""
  [ -n "$TTY" ] && { read -rp "$1 [$2]: " v <"$TTY" || true; }
  echo "${v:-$2}"
}

echo "== SubGate 部署向导 =="
UPSTREAM=$(ask "机场后端地址(含协议)" "https://backend.example.com")
SUBPATH=$(ask "订阅路径前缀" "/api/v1/client/subscribe")
GWPORT=$(ask "网关监听端口(Cloudflare Tunnel 指向它)" "18080")
ADMINPORT=$(ask "管理后台端口(仅绑定127.0.0.1，经隧道/SSH访问)" "18081")
HDR=$(ask "真实IP头(Cloudflare 用 CF-Connecting-IP)" "CF-Connecting-IP")
TRUSTED=$(ask "受信代理网段(逗号分隔，本机 cloudflared 保持默认)" "127.0.0.0/8,::1/128")
CERTDOMAIN=$(ask "证书监控域名(对外订阅域名，可空)" "")

TAG=$(git rev-parse --short HEAD 2>/dev/null || date +%Y%m%d%H%M%S)
IMAGE="subgate:${TAG}"
echo "构建镜像 $IMAGE ..."
docker build -t "$IMAGE" .
docker tag "$IMAGE" subgate:latest

rand_hex() { od -An -N "$1" -tx1 /dev/urandom | tr -d ' \n'; }
mkdir -p "$DATA/backups"
chmod 700 "$DATA/backups"
umask 077
NEW_SECRET=0
if [ ! -f "$DATA/secrets.json" ]; then
  PASS=$(rand_hex 12)
  PANEL=$(rand_hex 8)
  docker run --rm -v "$(pwd)/$DATA:/data" "$IMAGE" -init -data /data -user admin -pass "$PASS" -panel "$PANEL"
  NEW_SECRET=1
else
  echo "已存在 secrets.json：保留原密码、后台路径与 API Keys"
  PASS="（沿用原密码，见 $DATA/deploy-info.txt）"
fi

if [ ! -f "$DATA/config.json" ]; then
  docker run --rm -v "$(pwd)/$DATA:/data" "$IMAGE" \
    -init-config -data /data -upstream "$UPSTREAM" -sub-path "$SUBPATH" \
    -gateway-addr ":$GWPORT" -admin-addr "127.0.0.1:$ADMINPORT" \
    -real-ip-header "$HDR" -trusted-proxies "$TRUSTED" -cert-domain "$CERTDOMAIN"
else
  echo "已存在 config.json：保留运行配置（改上游请在后台设置页操作）"
fi

STAMP=$(date +%Y%m%d-%H%M%S)
for f in config.json secrets.json; do
  [ -f "$DATA/$f" ] && cp -p "$DATA/$f" "$DATA/backups/${f}.${STAMP}.bak"
done

restore_backups() {
  for f in config.json secrets.json; do
    if [ -f "$DATA/backups/${f}.${STAMP}.bak" ]; then
      cp -p "$DATA/backups/${f}.${STAMP}.bak" "$DATA/$f"
    fi
  done
}

OLD_IMAGE=$(docker inspect -f '{{.Image}}' subgate 2>/dev/null || true)
RUN_ARGS=(--network host --restart unless-stopped -v "$(pwd)/$DATA:/data")
[ -e /etc/localtime ] && RUN_ARGS+=(-v /etc/localtime:/etc/localtime:ro)
run_image() { docker run -d --name subgate "${RUN_ARGS[@]}" "$1" >/dev/null; }

docker rm -f subgate >/dev/null 2>&1 || true
if ! run_image "$IMAGE"; then
  echo "容器启动失败" >&2
  [ -n "$OLD_IMAGE" ] && run_image "$OLD_IMAGE" || true
  exit 1
fi

OK=0
for _ in $(seq 1 30); do
  if docker exec subgate /usr/local/bin/subgate -healthcheck -data /data >/dev/null 2>&1; then OK=1; break; fi
  sleep 1
done
if [ "$OK" != "1" ]; then
  echo "健康检查失败，最近日志：" >&2
  docker logs --tail 100 subgate >&2 || true
  docker rm -f subgate >/dev/null 2>&1 || true
  restore_backups
  if [ -n "$OLD_IMAGE" ]; then
    echo "正在回滚旧镜像并恢复切换前配置/机密 $OLD_IMAGE" >&2
    run_image "$OLD_IMAGE" || true
  fi
  exit 1
fi

INFO=$(
  cat <<INFO_EOF
========================================
SubGate 部署完成 $(date '+%F %T')
源码目录:  $(pwd)  (版本 $(git rev-parse --short HEAD 2>/dev/null || echo unknown))
镜像:      $IMAGE
$(docker exec subgate /usr/local/bin/subgate -print-info -data /data)
管理密码:  $PASS
更新:      cd $(pwd) && ./update.sh
日志:      docker logs -f subgate
========================================
INFO_EOF
)
echo "$INFO"
if [ "$NEW_SECRET" = 1 ]; then
  printf '%s\n' "$INFO" >"$DATA/deploy-info.txt"
  chmod 600 "$DATA/deploy-info.txt"
  echo "(访问信息已保存到 $(pwd)/$DATA/deploy-info.txt)"
fi

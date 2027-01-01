#!/usr/bin/env bash
# SubGate 更新：拉新代码 → 构建新镜像 → 备份配置 → 切换容器 → 健康检查 → 失败自动回滚。
set -euo pipefail
cd "$(dirname "$0")"
DATA=data
REF=${SUBGATE_REF:-main}

if [ -z "${SUBGATE_REEXEC:-}" ]; then
  if [ -d .git ]; then
    if [ -n "$(git status --porcelain --untracked-files=no)" ]; then
      if [ "${SUBGATE_ALLOW_DIRTY:-0}" = "1" ]; then
        echo "== 检测到已跟踪文件有本地修改，SUBGATE_ALLOW_DIRTY=1，跳过拉取"
      else
        echo "工作区存在未提交修改，拒绝覆盖。请先提交/暂存，或显式设置 SUBGATE_ALLOW_DIRTY=1。" >&2
        exit 1
      fi
    else
      echo "== 拉取最新代码 (origin/$REF)"
      git fetch --depth 1 origin "$REF"
      git reset --hard FETCH_HEAD
      if [ -n "${SUBGATE_EXPECTED_COMMIT:-}" ] && [ "$(git rev-parse HEAD)" != "$SUBGATE_EXPECTED_COMMIT" ]; then
        echo "提交校验失败" >&2
        exit 1
      fi
    fi
    echo "   代码版本: $(git rev-parse --short HEAD)"
  else
    echo "警告: 非 git 目录，跳过拉取，仅重新构建"
  fi
  SUBGATE_REEXEC=1 exec bash "$(pwd)/update.sh" "$@"
fi

command -v docker >/dev/null || { echo "需要 docker" >&2; exit 1; }
TAG=$(git rev-parse --short HEAD 2>/dev/null || date +%Y%m%d%H%M%S)
IMAGE="subgate:${TAG}"
echo "== 构建候选镜像 $IMAGE"
docker build -t "$IMAGE" .

mkdir -p "$DATA/backups"
chmod 700 "$DATA/backups"
umask 077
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

echo "== 切换容器"
docker rm -f subgate >/dev/null 2>&1 || true
if ! run_image "$IMAGE"; then
  echo "候选镜像启动失败" >&2
  [ -n "$OLD_IMAGE" ] && run_image "$OLD_IMAGE" || true
  exit 1
fi

OK=0
for _ in $(seq 1 30); do
  if docker exec subgate /usr/local/bin/subgate -healthcheck -data /data >/dev/null 2>&1; then OK=1; break; fi
  sleep 1
done
if [ "$OK" != "1" ]; then
  echo "失败: 新版本健康检查未通过，最近日志：" >&2
  docker logs --tail 100 subgate >&2 || true
  docker rm -f subgate >/dev/null 2>&1 || true
  restore_backups
  if [ -n "$OLD_IMAGE" ]; then
    echo "正在回滚旧镜像并恢复切换前配置/机密 $OLD_IMAGE" >&2
    if run_image "$OLD_IMAGE" && docker exec subgate /usr/local/bin/subgate -healthcheck -data /data >/dev/null 2>&1; then
      echo "旧版本已恢复" >&2
    else
      echo "警告: 旧版本也未能通过健康检查，请立即人工排查" >&2
    fi
  fi
  exit 1
fi

docker tag "$IMAGE" subgate:latest
echo "更新完成（配置与机密已保留，候选镜像 $IMAGE）"
docker exec subgate /usr/local/bin/subgate -print-info -data /data

#!/usr/bin/env bash
# deploy.sh / update.sh 共用的备份、容器切换与健康检查函数；调用前须已 cd 到仓库根目录。
DATA=${DATA:-data}
STAMP=$(date +%Y%m%d-%H%M%S)
backup_config() {
  mkdir -p "$DATA/backups"; chmod 700 "$DATA/backups"; umask 077
  for f in config.json secrets.json; do [ -f "$DATA/$f" ] && cp -p "$DATA/$f" "$DATA/backups/${f}.${STAMP}.bak"; done
}
restore_backups() {
  for f in config.json secrets.json; do
    [ -f "$DATA/backups/${f}.${STAMP}.bak" ] && cp -p "$DATA/backups/${f}.${STAMP}.bak" "$DATA/$f"
  done
}
# shellcheck disable=SC2034  # 由调用脚本使用
prepare_runtime() {
  OLD_IMAGE=$(docker inspect -f '{{.Image}}' subgate 2>/dev/null || true)
  RUN_ARGS=(--network host --restart unless-stopped -v "$(pwd)/$DATA:/data")
  [ -e /etc/localtime ] && RUN_ARGS+=(-v /etc/localtime:/etc/localtime:ro)
  return 0
}
run_image() { docker run -d --name subgate "${RUN_ARGS[@]}" "$1" >/dev/null; }
wait_healthy() {
  local tries=${1:-30}
  for _ in $(seq 1 "$tries"); do
    docker exec subgate /usr/local/bin/subgate -healthcheck -data /data >/dev/null 2>&1 && return 0
    sleep 1
  done
  return 1
}
show_logs() { docker logs --tail 100 subgate >&2 || true; }

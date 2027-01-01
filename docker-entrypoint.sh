#!/bin/sh
set -eu
if [ "$(id -u)" = "0" ]; then
  mkdir -p /data
  data_uid=$(stat -c %u /data)
  data_gid=$(stat -c %g /data)
  find /data -xdev -exec chown -h "$data_uid:$data_gid" {} +
  exec su-exec "$data_uid:$data_gid" /usr/local/bin/subgate "$@"
fi
exec /usr/local/bin/subgate "$@"

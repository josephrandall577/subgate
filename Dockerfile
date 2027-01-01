# 编译与运行都在容器内完成，主机无需 Go 工具链
FROM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -mod=readonly -trimpath -ldflags='-s -w' -o /subgate .

FROM alpine:3.22
# tzdata: /etc/localtime 挂载缺失时 TZ 环境变量仍可生效；su-exec: 修复数据卷权限后降权运行。
RUN apk add --no-cache ca-certificates tzdata su-exec
COPY --from=build /subgate /usr/local/bin/subgate
COPY docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
RUN chmod 755 /usr/local/bin/docker-entrypoint.sh
ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
CMD ["-data", "/data"]
HEALTHCHECK --interval=30s --timeout=8s --start-period=15s --retries=3 \
  CMD ["/usr/local/bin/subgate", "-healthcheck", "-data", "/data"]

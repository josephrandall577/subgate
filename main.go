package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

func healthDialHost(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return "127.0.0.1"
	}
	host = strings.Trim(host, "[]")
	if host == "" || host == "0.0.0.0" || host == "::" {
		return "127.0.0.1"
	}
	return host
}

func runHealthcheck(dataDir string) error {
	store, err := LoadStore(dataDir)
	if err != nil {
		return err
	}
	cfg := store.Config()
	_, panel := store.SecretsInfo()
	host := healthDialHost(cfg.AdminAddr)
	_, adminPort, err := net.SplitHostPort(cfg.AdminAddr)
	if err != nil {
		return err
	}
	url := "http://" + net.JoinHostPort(host, adminPort) + "/" + panel + "/"
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Get(url)
	if err != nil {
		return fmt.Errorf("管理后台无响应: %w", err)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("管理后台健康检查 HTTP %d", resp.StatusCode)
	}
	gwHost := healthDialHost(cfg.GatewayAddr)
	_, gwPort, err := net.SplitHostPort(cfg.GatewayAddr)
	if err != nil {
		return err
	}
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(gwHost, gwPort), 3*time.Second)
	if err != nil {
		return fmt.Errorf("网关端口无响应: %w", err)
	}
	_ = conn.Close()
	return nil
}

func main() {
	dataDir := flag.String("data", "data", "数据目录（配置+日志）")
	initMode := flag.Bool("init", false, "写入 secrets.json 后退出")
	initConfigMode := flag.Bool("init-config", false, "写入 config.json 后退出（供部署脚本安全生成 JSON）")
	healthcheck := flag.Bool("healthcheck", false, "检查管理后台与网关端口后退出")
	printInfo := flag.Bool("print-info", false, "打印当前监听地址与后台路径后退出")
	user := flag.String("user", "admin", "-init: 管理员用户名")
	pass := flag.String("pass", "", "-init: 管理员密码（空则随机生成）")
	panel := flag.String("panel", "", "-init: 后台隐藏路径（空则随机生成）")
	upstream := flag.String("upstream", "", "-init-config: 上游地址")
	subPath := flag.String("sub-path", defaultConfig().SubPath, "-init-config: 订阅路径前缀")
	gatewayAddr := flag.String("gateway-addr", defaultConfig().GatewayAddr, "-init-config: 网关监听地址")
	adminAddr := flag.String("admin-addr", defaultConfig().AdminAddr, "-init-config: 管理后台监听地址")
	realIPHeader := flag.String("real-ip-header", defaultConfig().RealIPHeader, "-init-config: 真实 IP 头")
	trusted := flag.String("trusted-proxies", strings.Join(defaultConfig().TrustedProxies, ","), "-init-config: 受信代理网段，逗号分隔")
	certDomain := flag.String("cert-domain", "", "-init-config: 证书监控域名")
	flag.Parse()

	if *healthcheck {
		if err := runHealthcheck(*dataDir); err != nil {
			log.Printf("健康检查失败: %v", err)
			os.Exit(1)
		}
		log.Printf("健康检查通过")
		return
	}
	if *printInfo {
		store, err := LoadStore(*dataDir)
		if err != nil {
			log.Fatal(err)
		}
		cfg := store.Config()
		user, panel := store.SecretsInfo()
		adminHost := healthDialHost(cfg.AdminAddr)
		_, adminPort, err := net.SplitHostPort(cfg.AdminAddr)
		if err != nil {
			log.Fatal(err)
		}
		fmt.Printf("网关监听: %s\n", cfg.GatewayAddr)
		fmt.Printf("管理后台: http://%s/%s/\n", net.JoinHostPort(adminHost, adminPort), panel)
		fmt.Printf("管理账号: %s\n", user)
		return
	}
	if *initConfigMode {
		cfg := defaultConfig()
		cfg.Upstream = strings.TrimSpace(*upstream)
		cfg.SubPath = strings.TrimSpace(*subPath)
		cfg.GatewayAddr = strings.TrimSpace(*gatewayAddr)
		cfg.AdminAddr = strings.TrimSpace(*adminAddr)
		cfg.RealIPHeader = strings.TrimSpace(*realIPHeader)
		cfg.CertDomain = strings.TrimSpace(*certDomain)
		cfg.TrustedProxies = nil
		for _, p := range strings.Split(*trusted, ",") {
			if p = strings.TrimSpace(p); p != "" {
				cfg.TrustedProxies = append(cfg.TrustedProxies, p)
			}
		}
		applyDefaults(&cfg)
		if err := validateConfig(&cfg); err != nil {
			log.Fatal(err)
		}
		if err := os.MkdirAll(*dataDir, 0o700); err != nil {
			log.Fatal(err)
		}
		if err := writeJSONFile(filepath.Join(*dataDir, "config.json"), cfg); err != nil {
			log.Fatal(err)
		}
		log.Printf("config.json 已写入")
		return
	}
	if *initMode {
		sec, err := writeSecrets(*dataDir, *user, *pass, *panel)
		if err != nil {
			log.Fatal(err)
		}
		log.Printf("secrets.json 已写入：用户 %s，后台路径 /%s/", sec.User, sec.PanelPath)
		return
	}

	store, err := LoadStore(*dataDir)
	if err != nil {
		log.Fatal(err)
	}
	logger, err := NewLogger(filepath.Join(*dataDir, "logs"))
	if err != nil {
		log.Fatal(err)
	}
	defer logger.Close()
	cfg := store.Config()
	logger.SetLimits(cfg.LogMaxMBPerDay, cfg.LogMaxTotalMB)
	go func() { // 日志自动清理：每小时按配置保留天数删过期文件（改配置热生效，今天永不删）
		for {
			if n, _ := logger.Cleanup(store.Config().LogRetainDays); n > 0 {
				log.Printf("日志自动清理: 删除 %d 个过期文件", n)
			}
			time.Sleep(time.Hour)
		}
	}()
	cloud := NewCloudIPs(filepath.Join(*dataDir, "cloud_ips.json"))
	go cloud.AutoRefresh(store)
	geo := NewGeoIP(filepath.Join(*dataDir, "geocn.mmdb"), filepath.Join(*dataDir, "geocity.mmdb"))
	go geo.AutoRefresh(store)

	if cfg.Upstream == "" {
		log.Printf("警告: 尚未配置上游地址，请到管理后台设置")
	}

	gwSrv := &http.Server{
		Addr: cfg.GatewayAddr, Handler: NewGateway(store, logger, cloud),
		ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second,
		WriteTimeout: 2 * time.Minute, IdleTimeout: 65 * time.Second, MaxHeaderBytes: 64 << 10,
	}
	adSrv := &http.Server{
		Addr: cfg.AdminAddr, Handler: NewAdmin(store, logger, cloud, geo),
		ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second,
		WriteTimeout: 2 * time.Minute, IdleTimeout: 65 * time.Second, MaxHeaderBytes: 64 << 10,
	}
	go func() {
		log.Printf("网关监听 %s（订阅路径 %s）", cfg.GatewayAddr, cfg.SubPath)
		if err := gwSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("网关: %v", err)
		}
	}()
	go func() {
		_, panelPath := store.SecretsInfo()
		log.Printf("管理后台监听 %s，路径 /%s/", cfg.AdminAddr, panelPath)
		if err := adSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("管理后台: %v", err)
		}
	}()

	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGINT, syscall.SIGTERM)
	<-ch
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := gwSrv.Shutdown(ctx); err != nil {
		log.Printf("网关关闭: %v", err)
	}
	if err := adSrv.Shutdown(ctx); err != nil {
		log.Printf("管理后台关闭: %v", err)
	}
}

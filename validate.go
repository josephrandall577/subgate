package main

import (
	"encoding/hex"
	"fmt"
	"net"
	"net/url"
	"path"
	"strconv"
	"strings"
)

func normalizeSubPath(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return ""
	}
	if strings.HasPrefix(v, "/") {
		return path.Clean(v)
	}
	return v
}

func validHTTPURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return false
	}
	return u.User == nil && u.Fragment == ""
}

func validateListenAddr(addr string) error {
	host, port, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return fmt.Errorf("监听地址须为 host:port 或 :port: %v", err)
	}
	if host != "" {
		if ip := net.ParseIP(host); ip == nil && strings.ContainsAny(host, " /\\") {
			return fmt.Errorf("监听主机名无效: %s", host)
		}
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return fmt.Errorf("监听端口须在 1-65535")
	}
	return nil
}

func validateHeaderName(v string) error {
	if v == "" {
		return nil
	}
	for _, r := range v {
		if !(r >= 'a' && r <= 'z') && !(r >= 'A' && r <= 'Z') && !(r >= '0' && r <= '9') && r != '-' {
			return fmt.Errorf("真实 IP 头名称无效: %s", v)
		}
	}
	return nil
}

func validateConfig(c *Config) error {
	if c.Upstream != "" && !validHTTPURL(c.Upstream) {
		return fmt.Errorf("上游地址须为 http(s)://host[:port] 形式，且不能包含用户信息或片段")
	}
	if !strings.HasPrefix(c.SubPath, "/") || strings.ContainsAny(c.SubPath, "\\?#") {
		return fmt.Errorf("订阅路径须以 / 开头且不能包含反斜杠、查询串或片段")
	}
	cleaned := path.Clean(c.SubPath)
	if cleaned != c.SubPath || strings.Contains(c.SubPath, "//") {
		return fmt.Errorf("订阅路径须为规范路径，不能包含点段或重复斜杠")
	}
	if err := validateListenAddr(c.GatewayAddr); err != nil {
		return fmt.Errorf("网关%s", err)
	}
	if err := validateListenAddr(c.AdminAddr); err != nil {
		return fmt.Errorf("后台%s", err)
	}
	if err := validateHeaderName(c.RealIPHeader); err != nil {
		return err
	}
	for _, t := range c.TrustedProxies {
		if _, err := parsePrefixLoose(t); err != nil {
			return fmt.Errorf("无效受信代理网段: %s", t)
		}
	}
	if c.RatePerMin <= 0 || c.RateBurst < 1 || c.SuspTokenIPs < 1 || c.SuspIPTokens < 1 ||
		c.LogRetainDays < 1 || c.RiskWindowMin < 1 || c.RiskCityChanges < 1 ||
		c.RiskProvinceChanges < 1 || c.RiskCityMinReqs < 1 || c.RiskCityMinSpanMin < 1 {
		return fmt.Errorf("限速、阈值、窗口、日志保留天数须为正数")
	}
	if c.RiskCityMinSpanMin >= c.RiskWindowMin {
		return fmt.Errorf("每城最短活跃跨度必须小于风险窗口")
	}
	if c.LogMaxMBPerDay < 1 || c.LogMaxTotalMB < c.LogMaxMBPerDay {
		return fmt.Errorf("日志容量须为正数，且总上限不能小于单日上限")
	}
	if c.GeoCNURL != "" && !validHTTPURL(c.GeoCNURL) {
		return fmt.Errorf("GeoCN 库地址须为 http(s) URL")
	}
	if c.GeoDBURL != "" && !validHTTPURL(c.GeoDBURL) {
		return fmt.Errorf("GeoIP 全球库地址须为 http(s) URL")
	}
	for name, hash := range map[string]string{"GeoCN SHA-256": c.GeoCNHash, "GeoIP 全球库 SHA-256": c.GeoDBHash} {
		if hash == "" {
			continue
		}
		b, err := hex.DecodeString(hash)
		if err != nil || len(b) != 32 {
			return fmt.Errorf("%s 必须为空或 64 位十六进制", name)
		}
	}
	if c.ASNURLTemplate != "" {
		if !validHTTPURL(strings.ReplaceAll(strings.ReplaceAll(c.ASNURLTemplate, "%d", "1"), "%s", "ipv4.txt")) ||
			!strings.Contains(c.ASNURLTemplate, "%d") || !strings.Contains(c.ASNURLTemplate, "%s") {
			return fmt.Errorf("云IP数据源模板须为包含 %%d 与 %%s 的 http(s) URL")
		}
	}
	if d := strings.TrimSpace(c.CertDomain); d != "" {
		if strings.ContainsAny(d, ":/\\?#@ \t\r\n") && net.ParseIP(d) == nil {
			return fmt.Errorf("证书监控域名只填写主机名，不要包含协议、端口或路径")
		}
	}
	return nil
}

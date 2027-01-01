package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func newTestGW(t *testing.T, upstream string, mut func(*Config)) (*Gateway, *Store, *Logger) {
	t.Helper()
	dir := t.TempDir()
	store, err := LoadStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Update(func(c *Config) error {
		c.Upstream = upstream
		c.SubPath = "/sub"
		c.RealIPHeader = "CF-Connecting-IP"
		c.TrustedProxies = []string{"127.0.0.0/8", "::1/128"}
		c.RatePerMin = 6000
		c.RateBurst = 1000
		if mut != nil {
			mut(c)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	logger, err := NewLogger(filepath.Join(dir, "logs"))
	if err != nil {
		t.Fatal(err)
	}
	cloud := NewCloudIPs(filepath.Join(dir, "cloud_ips.json"))
	cloud.data["testcloud"] = &providerData{Name: "测试云", CIDRs: []string{"55.0.0.0/8"}}
	cloud.rebuild()
	return NewGateway(store, logger, cloud), store, logger
}

func TestGatewayChain(t *testing.T) {
	var lastRealIP atomic.Value
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lastRealIP.Store(r.Header.Get("X-Real-IP"))
		w.Write([]byte("UPSTREAM_OK"))
	}))
	defer up.Close()

	gw, store, logger := newTestGW(t, up.URL, func(c *Config) {
		c.IPWhitelist = []Entry{{Value: "10.0.0.1"}}
		c.IPBlacklist = []Entry{{Value: "10.0.0.0/8"}}
		c.UABan = []Entry{{Value: "EvilBot"}}
		c.UAAllow = []Entry{{Value: "GoodClient"}}
		c.TokenBlacklist = []Entry{{Value: "watchedtoken"}}
	})
	srv := httptest.NewServer(gw)
	defer srv.Close()
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}

	do := func(path, ip, ua string) (*http.Response, error) {
		req, _ := http.NewRequest("GET", srv.URL+path, nil)
		req.Header.Set("CF-Connecting-IP", ip)
		req.Header.Set("User-Agent", ua) // 空串时 Go 不发送 UA 头
		return client.Do(req)
	}
	wantOK := func(name, path, ip, ua string) {
		t.Helper()
		resp, err := do(path, ip, ua)
		if err != nil {
			t.Fatalf("%s: 应放行却被断连: %v", name, err)
		}
		resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Fatalf("%s: status=%d", name, resp.StatusCode)
		}
	}
	wantDrop := func(name, path, ip, ua string) {
		t.Helper()
		resp, err := do(path, ip, ua)
		if err == nil {
			resp.Body.Close()
			t.Fatalf("%s: 应断连却返回 %d", name, resp.StatusCode)
		}
	}

	wantOK("正常订阅", "/sub?token=abc", "1.2.3.4", "Clash/1.0")
	if got, _ := lastRealIP.Load().(string); got != "1.2.3.4" {
		t.Fatalf("上游收到 X-Real-IP=%q", got)
	}
	wantOK("白名单优先于黑名单/UA/路径", "/anything", "10.0.0.1", "curl/8.0")
	wantDrop("IP黑名单", "/sub?token=a", "10.0.0.2", "Clash/1.0")
	wantDrop("云厂商IP", "/sub?token=a", "55.1.2.3", "Clash/1.0")
	wantDrop("内置UA规则", "/sub?token=a", "2.2.2.2", "curl/8.0")
	wantDrop("自定义UA黑名单", "/sub?token=a", "2.2.2.3", "MyEVILBOT/2.0")
	wantDrop("空UA", "/sub?token=a", "2.2.2.4", "")
	wantOK("UA白名单覆盖内置规则", "/sub?token=a", "2.2.2.5", "GoodClient curl/8.0")
	wantDrop("非订阅路径", "/", "2.2.2.6", "Clash/1.0")
	wantOK("Token黑名单仅监控不拦截", "/sub?token=watchedtoken", "2.2.2.7", "Clash/1.0")

	// 限速：60/min 突发2 → 第3个立即请求 429
	if err := store.Update(func(c *Config) error { c.RatePerMin = 60; c.RateBurst = 2; return nil }); err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 2; i++ {
		resp, err := do("/sub?token=a", "7.7.7.7", "Clash/1.0")
		if err != nil || resp.StatusCode != 200 {
			t.Fatalf("限速前第%d个请求应放行: %v", i, err)
		}
		resp.Body.Close()
	}
	resp, err := do("/sub?token=a", "7.7.7.7", "Clash/1.0")
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("限速应返回429, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	// 访问日志落盘且带拦截原因
	time.Sleep(100 * time.Millisecond)
	entries := logger.Query(QueryOpts{Range: "today", Limit: 1000})
	if len(entries) == 0 {
		t.Fatal("无访问日志")
	}
	found := false
	for _, e := range entries {
		if e.Block == "IP黑名单" {
			found = true
		}
	}
	if !found {
		t.Fatal("日志缺少拦截原因")
	}

	// BlockOnly 服务端过滤：只返拦截记录
	blocked := logger.Query(QueryOpts{Range: "today", Limit: 1000, BlockOnly: true})
	if len(blocked) == 0 {
		t.Fatal("BlockOnly 查询应有结果")
	}
	for _, e := range blocked {
		if e.Block == "" {
			t.Fatal("BlockOnly 查询返回了放行记录")
		}
	}

	// Hourly 桶总和 = 总请求数，独立IP > 0
	an := logger.AnalyzeToday(nil, 2, 2)
	sum := 0
	for _, hb := range an.Hourly {
		sum += hb.Total
	}
	if sum != an.Total || an.Total != len(entries) {
		t.Fatalf("Hourly 桶总和=%d, Total=%d, 日志条数=%d，应相等", sum, an.Total, len(entries))
	}
	if an.UniqIPs == 0 {
		t.Fatal("UniqIPs 应 > 0")
	}
}

func TestParsePrefixLoose(t *testing.T) {
	p, err := parsePrefixLoose("1.2.3.4")
	if err != nil || p.String() != "1.2.3.4/32" {
		t.Fatalf("%v %v", p, err)
	}
	if _, err := parsePrefixLoose("10.0.0.0/8"); err != nil {
		t.Fatal(err)
	}
	if _, err := parsePrefixLoose("abc"); err == nil {
		t.Fatal("非法输入应报错")
	}
}

func TestClientIP(t *testing.T) {
	r := &Rules{header: "X-Forwarded-For", trusted: compilePrefixes([]string{"127.0.0.0/8"})}
	req, _ := http.NewRequest("GET", "/", nil)
	req.RemoteAddr = "127.0.0.1:1234"
	req.Header.Set("X-Forwarded-For", "9.9.9.9, 8.8.8.8")
	if ip := clientIP(req, r); ip.String() != "8.8.8.8" {
		t.Fatalf("受信来源应取头部最右IP(最左可伪造), got %s", ip)
	}
	req.RemoteAddr = "1.1.1.1:1234" // 非受信来源：忽略头，防伪造
	if ip := clientIP(req, r); ip.String() != "1.1.1.1" {
		t.Fatalf("非受信来源应取连接IP, got %s", ip)
	}
}

func TestLogImportDedupe(t *testing.T) {
	l, err := NewLogger(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	line := `{"ts":"2024-01-02T03:04:05+08:00","ip":"1.1.1.1","method":"GET","path":"/sub?token=x","status":200,"bytes":10,"ua":"Clash"}`
	a1, err := l.Import(line + "\n" + line)
	if err != nil || a1 != 1 {
		t.Fatalf("同批重复应去重, added=%d err=%v", a1, err)
	}
	a2, _ := l.Import(line)
	if a2 != 0 {
		t.Fatalf("再次导入应全部去重, added=%d", a2)
	}
}

func TestExtractToken(t *testing.T) {
	cases := []struct{ url, want string }{
		{"/api/v1/client/subscribe?token=abc", "abc"}, // 查询参数优先,不限长度
		{"/nowhereOwO/b67c0722c6530ed44043a106e19868d1", "b67c0722c6530ed44043a106e19868d1"},
		{"/nowhereOwO/0ccf3f16f5fdbcec2dcd0c8244c70dd6&flag=meta", "0ccf3f16f5fdbcec2dcd0c8244c70dd6"}, // 客户端误用&拼参数（无?）
		{"/b67c0722c6530ed44043a106e19868d1", "b67c0722c6530ed44043a106e19868d1"},                      // 无前缀
		{"/sub/550e8400-e29b-41d4-a716-446655440000", "550e8400-e29b-41d4-a716-446655440000"},          // UUID
		{"/api/v1/client/subscribe", ""},                                                               // 末段是普通路径词,太短不算
		{"/sub/short", ""},
		{"/", ""},
	}
	for _, c := range cases {
		req := httptest.NewRequest("GET", c.url, nil)
		if got := extractToken(req); got != c.want {
			t.Errorf("extractToken(%q)=%q want %q", c.url, got, c.want)
		}
	}
}

func TestRiskyTokens(t *testing.T) {
	l, err := NewLogger(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	add := func(minAgo int, tok, ip string) {
		l.Write(&LogEntry{TS: now.Add(-time.Duration(minAgo) * time.Minute), IP: ip, Token: tok, Status: 200, Path: "/sub"})
	}
	lookup := func(ip string) string {
		return map[string]string{
			"1.1.1.1": "广东省 深圳市",
			"2.2.2.2": "广东省 广州市",
			"3.3.3.3": "浙江省 杭州市",
			"4.4.4.4": "江苏省 南京市",
		}[ip]
	}
	// tokA：深圳/南京/杭州交错拉取，跨市和跨省均触发；tokB：单城+未知；tokC：窗口外；
	// tokD：同省双城交替 4 次，未达跨市 5 次且无跨省变化，不触发。
	for _, e := range []struct {
		minAgo int
		ip     string
		user   string
	}{
		{50, "1.1.1.1", "tokenAtokenAtokenA"},
		{45, "4.4.4.4", "tokenAtokenAtokenA"},
		{40, "3.3.3.3", "tokenAtokenAtokenA"},
		{20, "1.1.1.1", "tokenAtokenAtokenA"},
		{15, "4.4.4.4", "tokenAtokenAtokenA"},
		{10, "3.3.3.3", "tokenAtokenAtokenA"},
		{45, "1.1.1.1", "tokenBtokenBtokenB"},
		{35, "9.9.9.9", "tokenBtokenBtokenB"},
		{25, "1.1.1.1", "tokenBtokenBtokenB"},
		{600, "1.1.1.1", "tokenCtokenCtokenC"},
		{590, "2.2.2.2", "tokenCtokenCtokenC"},
		{580, "3.3.3.3", "tokenCtokenCtokenC"},
		{50, "1.1.1.1", "tokenDtokenDtokenD"},
		{45, "2.2.2.2", "tokenDtokenDtokenD"},
		{30, "1.1.1.1", "tokenDtokenDtokenD"},
		{25, "2.2.2.2", "tokenDtokenDtokenD"},
		{5, "1.1.1.1", "tokenDtokenDtokenD"},
	} {
		add(e.minAgo, e.user, e.ip)
	}
	l.Close()

	rules := RiskRules{
		Window: time.Hour, MinCities: 5, MinProvinces: 3,
		MinCityReqs: 2, MinCitySpan: 10 * time.Minute,
	}
	out := l.RiskyTokens(lookup, rules, nil)
	if len(out) != 1 || out[0].Token != "tokenAtokenAtokenA" {
		t.Fatalf("应仅 tokenA 触发风险: %+v", out)
	}
	r := out[0]
	if r.CityCount != 3 || r.EffectiveCityCount != 3 || r.Changes != 5 || r.ProvinceChanges != 5 || r.IPs != 3 || r.Reqs != 6 || len(r.Cities) != 3 {
		t.Fatalf("tokenA 统计错误: %+v", r)
	}
	rules.MinCities, rules.MinProvinces = 6, 6
	if got := l.RiskyTokens(lookup, rules, nil); len(got) != 0 {
		t.Fatalf("提高阈值后应无风险: %+v", got)
	}
	rules.MinCities, rules.MinProvinces = 5, 3
	if got := l.RiskyTokens(lookup, rules, map[string]bool{"tokenAtokenAtokenA": true}); len(got) != 0 {
		t.Fatalf("黑名单排除后应为空: %+v", got)
	}
}

func TestRiskyAPIAuth(t *testing.T) {
	dir := t.TempDir()
	store, err := LoadStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	logger, err := NewLogger(filepath.Join(dir, "logs"))
	if err != nil {
		t.Fatal(err)
	}
	ad := NewAdmin(store, logger, NewCloudIPs(filepath.Join(dir, "cloud_ips.json")), NewGeoIP(filepath.Join(dir, "geocn.mmdb"), filepath.Join(dir, "geocity.mmdb")))
	srv := httptest.NewServer(ad)
	defer srv.Close()
	_, panel := store.SecretsInfo()

	get := func(key string) int {
		req, _ := http.NewRequest("GET", srv.URL+"/"+panel+"/api/risky", nil)
		if key != "" {
			req.Header.Set("Authorization", "Bearer "+key)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if got := get(""); got != 401 {
		t.Fatalf("无凭证应401, got %d", got)
	}
	if got := get("wrong-key"); got != 401 {
		t.Fatalf("错误 Key 应401, got %d", got)
	}
	key, _, err := store.RotateDefaultAPIKey()
	if err != nil || key == "" {
		t.Fatalf("应能生成 API Key: %v", err)
	}
	if got := get(key); got != 200 {
		t.Fatalf("正确 Key 应200, got %d", got)
	}

	// ack：加入Token黑名单且幂等
	ack := func(body string) (int, string) {
		req, _ := http.NewRequest("POST", srv.URL+"/"+panel+"/api/risky/ack", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+key)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	if code, body := ack(`{"tokens":["tokenAtokenAtokenA"," "]}`); code != 200 || !strings.Contains(body, `"acked":1`) {
		t.Fatalf("ack 应成功且 acked=1: %d %s", code, body)
	}
	if code, body := ack(`{"tokens":["tokenAtokenAtokenA"]}`); code != 200 || !strings.Contains(body, `"acked":0`) {
		t.Fatalf("重复 ack 应幂等 acked=0: %d %s", code, body)
	}
	bl := store.Config().TokenBlacklist
	if len(bl) != 1 || bl[0].Value != "tokenAtokenAtokenA" {
		t.Fatalf("ack 后应进入Token黑名单: %+v", bl)
	}
	if code, _ := ack(`{"tokens":[]}`); code != 400 {
		t.Fatalf("空 tokens 应400, got %d", code)
	}
}

func TestConfigSnapshotRace(t *testing.T) {
	store, err := LoadStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	_ = store.Update(func(c *Config) error {
		c.IPBlacklist = append(c.IPBlacklist, Entry{Value: "1.2.3.4"})
		return nil
	})
	done := make(chan struct{})
	go func() { // 写者：就地改写列表元素(listsAdd 改备注的形态)
		defer close(done)
		for i := 0; i < 100; i++ {
			_ = store.Update(func(c *Config) error { c.IPBlacklist[0].Remark = "x"; return nil })
		}
	}()
	for i := 0; i < 100; i++ { // 读者：遍历快照(analysis/listsGet 的形态)
		for _, e := range store.Config().IPBlacklist {
			_ = e.Remark
		}
	}
	<-done
}

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestReviewSubpathBoundaryAndEncoding(t *testing.T) {
	cases := []struct {
		url  string
		want bool
	}{
		{"http://example.test/sub", true},
		{"http://example.test/sub/", true},
		{"http://example.test/sub/token", true},
		{"http://example.test/subanything", false},
		{"http://example.test/sub/../admin", false},
		{"http://example.test/sub/%2e%2e/admin", false},
		{"http://example.test/sub/a%2fb", false},
		{"http://example.test/sub//token", false},
		{"http://example.test/other", false},
	}
	for _, tc := range cases {
		req := httptest.NewRequest(http.MethodGet, tc.url, nil)
		if got := subscriptionPathAllowed(req, "/sub"); got != tc.want {
			t.Errorf("subscriptionPathAllowed(%q)=%v want %v", tc.url, got, tc.want)
		}
	}
}

func TestForwardedProtoBehindTrustedTunnel(t *testing.T) {
	got := make(chan string, 1)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got <- r.Header.Get("X-Forwarded-Proto")
		_, _ = w.Write([]byte("ok"))
	}))
	defer up.Close()
	gw, _, logger := newTestGW(t, up.URL, nil)
	defer logger.Close()
	srv := httptest.NewServer(gw)
	defer srv.Close()
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/sub?token=x", nil)
	req.Header.Set("CF-Connecting-IP", "1.2.3.4")
	req.Header.Set("User-Agent", "Clash/1.0")
	req.Header.Set("X-Forwarded-Proto", "https")
	resp, err := (&http.Client{Transport: &http.Transport{DisableKeepAlives: true}}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if proto := <-got; proto != "https" {
		t.Fatalf("上游应收到 https，实际 %q", proto)
	}
}

func TestClientIPMultiHopAndMalformedChain(t *testing.T) {
	r := &Rules{header: "X-Forwarded-For", trusted: compilePrefixes([]string{"127.0.0.0/8", "8.8.8.8"})}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "127.0.0.1:1234"
	req.Header.Set("X-Forwarded-For", "9.9.9.9, 8.8.8.8")
	if ip := clientIP(req, r); ip != netip.MustParseAddr("9.9.9.9") {
		t.Fatalf("多级受信代理应从右向左跳过受信跳，得到 %s", ip)
	}
	req.Header.Set("X-Forwarded-For", "9.9.9.9, not-an-ip")
	if ip := clientIP(req, r); ip != netip.MustParseAddr("127.0.0.1") {
		t.Fatalf("畸形链应退回直连地址，得到 %s", ip)
	}
}

func TestDropWithoutHijackerAbortsWithoutResponse(t *testing.T) {
	recovered := func() (v any) {
		defer func() { v = recover() }()
		drop(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil))
		return nil
	}()
	if recovered != http.ErrAbortHandler {
		t.Fatalf("不支持 Hijack 时应 panic ErrAbortHandler，实际 %#v", recovered)
	}
}

func TestRiskOnlyCountsSuccessfulAllowedSubscriptionPulls(t *testing.T) {
	l, err := NewLogger(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	now := time.Now().Add(-3 * time.Hour)
	cities := map[string]string{
		"1.1.1.1": "广东省 深圳市", "2.2.2.2": "广东省 广州市",
		"3.3.3.3": "浙江省 杭州市", "4.4.4.4": "江苏省 南京市", "5.5.5.5": "四川省 成都市",
	}
	for ip := range cities {
		for _, add := range []time.Duration{0, 10 * time.Minute} {
			l.Write(&LogEntry{TS: now.Add(add), Token: "good-token-123456", IP: ip, Status: 200, Path: "/sub?token=good-token-123456"})
			l.Write(&LogEntry{TS: now.Add(add), Token: "blocked-token-123456", IP: ip, Status: 200, Path: "/sub?token=blocked-token-123456", Block: "UA黑名单"})
			l.Write(&LogEntry{TS: now.Add(add), Token: "wrong-path-123456", IP: ip, Status: 200, Path: "/other?token=wrong-path-123456"})
			l.Write(&LogEntry{TS: now.Add(add), Token: "failed-upstream-123456", IP: ip, Status: 502, Path: "/sub?token=failed-upstream-123456"})
		}
	}
	out := l.RiskyTokens(func(ip string) string { return cities[ip] }, RiskRules{
		Window: 6 * time.Hour, MinCities: 5, MinProvinces: 3, MinCityReqs: 2, MinCitySpan: 10 * time.Minute, SubPath: "/sub",
	}, nil)
	if len(out) != 1 || out[0].Token != "good-token-123456" {
		t.Fatalf("只应统计成功放行的规范订阅请求，得到 %+v", out)
	}
}

func TestGeoRiskReadyRequiresCNCityDB(t *testing.T) {
	g := NewGeoIP(filepath.Join(t.TempDir(), "cn.mmdb"), filepath.Join(t.TempDir(), "city.mmdb"))
	if g.Loaded() || g.RiskReady() {
		t.Fatalf("空目录不应报告任何 Geo 就绪")
	}
}

func TestStoreUpdateFailureLeavesRuntimeUnchanged(t *testing.T) {
	dir := t.TempDir()
	s, err := LoadStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(c *Config) error { c.Upstream = "https://old.example"; return nil }); err != nil {
		t.Fatal(err)
	}
	oldCfg, oldRev := s.Config(), s.Config().Revision
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	err = s.Update(func(c *Config) error { c.Upstream = "https://new.example"; return nil })
	if err == nil {
		t.Fatal("只读目录写盘应失败")
	}
	if got := s.Config(); got.Upstream != oldCfg.Upstream || got.Revision != oldRev {
		t.Fatalf("写盘失败后运行态被污染: %+v", got)
	}
	if got := s.Rules().upstream.String(); got != "https://old.example" {
		t.Fatalf("写盘失败后网关规则被污染: %s", got)
	}
}

func TestStoreOptimisticRevisionConflict(t *testing.T) {
	s, err := LoadStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	r0 := s.Config().Revision
	if err := s.UpdateExpected(&r0, func(c *Config) error { c.RatePerMin = 21; return nil }); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateExpected(&r0, func(c *Config) error { c.RatePerMin = 22; return nil }); !errors.Is(err, ErrRevisionConflict) {
		t.Fatalf("旧 revision 应冲突，得到 %v", err)
	}
	if got := s.Config().RatePerMin; got != 21 {
		t.Fatalf("冲突请求不应修改配置，得到 %v", got)
	}
}

func TestAPIKeyHashingScopesAndRotation(t *testing.T) {
	dir := t.TempDir()
	s, err := LoadStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	key, _, err := s.CreateAPIKey("reader", []string{ScopeRiskyRead})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := s.AuthenticateAPIKey(key, ScopeRiskyRead); !ok {
		t.Fatal("只读 Key 应能读取风险")
	}
	if _, ok := s.AuthenticateAPIKey(key, ScopeRiskyAck); ok {
		t.Fatal("只读 Key 不应具备 ack 权限")
	}
	b, _ := os.ReadFile(filepath.Join(dir, "secrets.json"))
	if bytes.Contains(b, []byte(key)) {
		t.Fatal("secrets.json 不应保存 API Key 明文")
	}
	newKey, _, err := s.RotateDefaultAPIKey()
	if err != nil || newKey == "" {
		t.Fatalf("轮换失败: %v", err)
	}
	if _, ok := s.AuthenticateAPIKey(key, ScopeRiskyRead); ok {
		t.Fatal("轮换后旧 Key 必须失效")
	}
	if _, ok := s.AuthenticateAPIKey(newKey, ScopeRiskyAck); !ok {
		t.Fatal("新默认 Key 应具备 ack 权限")
	}
}

func TestLoginRateStateAndCSRF(t *testing.T) {
	dir := t.TempDir()
	store, err := LoadStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetCredentials("admin", "password123"); err != nil {
		t.Fatal(err)
	}
	logger, _ := NewLogger(filepath.Join(dir, "logs"))
	defer logger.Close()
	ad := NewAdmin(store, logger, NewCloudIPs(filepath.Join(dir, "cloud.json")), NewGeoIP(filepath.Join(dir, "cn.mmdb"), filepath.Join(dir, "city.mmdb")))
	for i := 0; i < loginMaxFailures; i++ {
		ad.recordLoginFailure("203.0.113.9")
	}
	if ad.loginBlocked("203.0.113.9") <= 0 {
		t.Fatal("连续失败后应进入登录封禁")
	}

	srv := httptest.NewServer(ad)
	defer srv.Close()
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	_, panel := store.SecretsInfo()
	base := srv.URL + "/" + panel + "/api/"
	loginBody := strings.NewReader(`{"user":"admin","pass":"password123"}`)
	req, _ := http.NewRequest(http.MethodPost, base+"login", loginBody)
	req.Header.Set("Content-Type", "text/plain")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("text/plain 登录应被拒绝，得到 %d", resp.StatusCode)
	}
	req, _ = http.NewRequest(http.MethodPost, base+"login", strings.NewReader(`{"user":"admin","pass":"password123"}`))
	req.Header.Set("Content-Type", "application/json")
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("正常登录失败: %d", resp.StatusCode)
	}
	req, _ = http.NewRequest(http.MethodGet, base+"settings", nil)
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var settings map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&settings)
	resp.Body.Close()
	patch := map[string]any{"revision": settings["revision"], "rate_per_min": 31}
	pb, _ := json.Marshal(patch)
	req, _ = http.NewRequest(http.MethodPatch, base+"settings", bytes.NewReader(pb))
	req.Header.Set("Content-Type", "application/json")
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("无 CSRF 的会话写请求应 403，得到 %d", resp.StatusCode)
	}
	var csrf string
	for _, c := range jar.Cookies(req.URL) {
		if c.Name == "sgc" {
			csrf = c.Value
		}
	}
	req, _ = http.NewRequest(http.MethodPatch, base+"settings", bytes.NewReader(pb))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-CSRF-Token", csrf)
	req.Header.Set("Origin", srv.URL)
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("携带 CSRF 的 PATCH 应成功，得到 %d", resp.StatusCode)
	}
}

func TestImportedLogTimezoneAndTodayAnalysis(t *testing.T) {
	oldLocal := time.Local
	loc, err := time.LoadLocation("Asia/Singapore")
	if err != nil {
		t.Fatal(err)
	}
	time.Local = loc
	t.Cleanup(func() { time.Local = oldLocal })
	l, err := NewLogger(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	now := time.Now().In(loc)
	ts := time.Date(now.Year(), now.Month(), now.Day(), 1, 0, 0, 0, loc).UTC()
	b, _ := json.Marshal(LogEntry{TS: ts, IP: "1.2.3.4", Method: "GET", Path: "/sub?token=x", Status: 200, UA: "Clash"})
	if _, err := l.Import(string(b)); err != nil {
		t.Fatal(err)
	}
	if got := l.Query(QueryOpts{Range: "today", Limit: 10}); len(got) != 1 {
		t.Fatalf("本地今天的事件导入后应进入 today 查询，得到 %d", len(got))
	}
	if got := l.AnalyzeTodayForTest(); got != 1 {
		t.Fatalf("今日分析应包含跨时区导入事件，得到 %d", got)
	}
}

func TestLogQueryRingAndSizeCapAndRetentionBoundary(t *testing.T) {
	l, _ := NewLogger(t.TempDir())
	now := time.Now()
	for i := 0; i < 10; i++ {
		l.Write(&LogEntry{TS: now.Add(time.Duration(i) * time.Millisecond), Token: "t" + string(rune('0'+i)), IP: "1.1.1.1", Status: 200, Path: "/sub"})
	}
	l.Close()
	got := l.Query(QueryOpts{Range: "today", Limit: 3})
	if len(got) != 3 || got[0].Token != "t9" || got[2].Token != "t7" {
		t.Fatalf("Query 应只保留最新 N 条并倒序: %+v", got)
	}

	capped, _ := NewLogger(t.TempDir())
	capped.mu.Lock()
	capped.maxDayBytes = 300
	capped.mu.Unlock()
	for i := 0; i < 20; i++ {
		capped.Write(&LogEntry{TS: now.Add(time.Duration(i) * time.Millisecond), IP: "1.1.1.1", UA: strings.Repeat("x", 100), Status: 200, Path: "/sub"})
	}
	capped.Close()
	if capped.Stats().Dropped == 0 {
		t.Fatal("超过单日上限应记录 dropped")
	}

	clean, _ := NewLogger(t.TempDir())
	for _, daysAgo := range []int{4, 5} {
		day := time.Now().AddDate(0, 0, -daysAgo).Format(dayFmt)
		if err := os.WriteFile(logFile(clean.dir, day), []byte("{}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	removed, err := clean.Cleanup(5)
	if err != nil || removed != 1 {
		t.Fatalf("保留5天应只删除第6个日历日，removed=%d err=%v", removed, err)
	}
}

func TestCloudPrefixTrieAndTruncatedFetch(t *testing.T) {
	c := NewCloudIPs(filepath.Join(t.TempDir(), "cloud.json"))
	c.data["a"] = &providerData{Name: "A", CIDRs: []string{"10.0.0.0/8", "2001:db8::/32", "::ffff:192.0.2.0/120"}}
	c.data["b"] = &providerData{Name: "B", CIDRs: []string{"10.1.0.0/16"}}
	c.rebuild()
	if got := c.Match(netip.MustParseAddr("10.1.2.3")); got != "B" {
		t.Fatalf("应命中更长前缀 B，得到 %q", got)
	}
	if got := c.Match(netip.MustParseAddr("10.2.3.4")); got != "A" {
		t.Fatalf("应命中 A /8，得到 %q", got)
	}
	if got := c.Match(netip.MustParseAddr("2001:db8::1")); got != "A" {
		t.Fatalf("应命中 IPv6 A，得到 %q", got)
	}
	if got := c.Match(netip.MustParseAddr("192.0.2.1")); got != "A" {
		t.Fatalf("IPv4-mapped 前缀应安全命中，得到 %q", got)
	}

	oldHTTP := cloudHTTP
	t.Cleanup(func() { cloudHTTP = oldHTTP })
	cloudHTTP = &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(strings.Repeat("#", (8<<20)+1)))}, nil
	})}
	if _, err := fetchCIDRs("https://example.test/list.txt"); err == nil {
		t.Fatal("超过 8MB 的响应必须报错，不能当成功截断")
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// AnalyzeToday wrapper keeps the assertion readable while exercising production analysis.
func (l *Logger) AnalyzeTodayForTest() int { return l.AnalyzeToday(nil, 3, 3).Total }

func TestConfigUpgradesLegacyUnpinnedSources(t *testing.T) {
	dir := t.TempDir()
	legacy := map[string]any{
		"geo_cn_url":       legacyDefaultGeoCNURL,
		"geo_db_url":       legacyDefaultGeoDBURL,
		"asn_url_template": legacyDefaultASNTemplate,
	}
	if err := writeJSONFile(filepath.Join(dir, "config.json"), legacy); err != nil {
		t.Fatal(err)
	}
	s, err := LoadStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	cfg := s.Config()
	if cfg.GeoCNURL != defaultGeoCNURL || cfg.GeoCNHash != defaultGeoCNHash ||
		cfg.GeoDBURL != defaultGeoDBURL || cfg.GeoDBHash != defaultGeoDBHash ||
		cfg.ASNURLTemplate != defaultASNTemplate {
		t.Fatalf("旧 latest/master 数据源应迁移到固定版本: %+v", cfg)
	}
}

func TestGeoDownloadRejectsChecksumMismatchBeforeInstall(t *testing.T) {
	oldHTTP := geoHTTP
	t.Cleanup(func() { geoHTTP = oldHTTP })
	geoHTTP = &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("not-an-mmdb"))}, nil
	})}
	dir := t.TempDir()
	g := NewGeoIP(filepath.Join(dir, "cn.mmdb"), filepath.Join(dir, "city.mmdb"))
	err := download(g, &g.cn, "https://example.test/cn.mmdb", strings.Repeat("0", 64))
	if err == nil || !strings.Contains(err.Error(), "SHA-256") {
		t.Fatalf("摘要不匹配必须拒绝安装，得到 %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(dir, "cn.mmdb")); !os.IsNotExist(statErr) {
		t.Fatalf("校验失败不应写入目标库: %v", statErr)
	}
}

func TestMachineAPIEnforcesScopes(t *testing.T) {
	dir := t.TempDir()
	store, err := LoadStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	logger, _ := NewLogger(filepath.Join(dir, "logs"))
	defer logger.Close()
	ad := NewAdmin(store, logger, NewCloudIPs(filepath.Join(dir, "cloud.json")), NewGeoIP(filepath.Join(dir, "cn.mmdb"), filepath.Join(dir, "city.mmdb")))
	srv := httptest.NewServer(ad)
	defer srv.Close()
	_, panel := store.SecretsInfo()
	readKey, _, _ := store.CreateAPIKey("read-only", []string{ScopeRiskyRead})
	ackKey, _, _ := store.CreateAPIKey("ack-only", []string{ScopeRiskyAck})
	do := func(method, key, body string) int {
		req, _ := http.NewRequest(method, srv.URL+"/"+panel+"/api/risky", strings.NewReader(body))
		if method == http.MethodPost {
			req.URL.Path += "/ack"
			req.Header.Set("Content-Type", "application/json")
		}
		req.Header.Set("Authorization", "Bearer "+key)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if got := do(http.MethodGet, readKey, ""); got != http.StatusOK {
		t.Fatalf("read-only Key 应可 GET，得到 %d", got)
	}
	if got := do(http.MethodPost, readKey, `{"tokens":["x"]}`); got != http.StatusUnauthorized {
		t.Fatalf("read-only Key 不应可 ack，得到 %d", got)
	}
	if got := do(http.MethodGet, ackKey, ""); got != http.StatusUnauthorized {
		t.Fatalf("ack-only Key 不应可 GET，得到 %d", got)
	}
	if got := do(http.MethodPost, ackKey, `{"tokens":["x"]}`); got != http.StatusOK {
		t.Fatalf("ack-only Key 应可 ack，得到 %d", got)
	}
}

func TestLegacySettingsURLChangeClearsStaleGeoHash(t *testing.T) {
	dir := t.TempDir()
	store, err := LoadStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	logger, _ := NewLogger(filepath.Join(dir, "logs"))
	defer logger.Close()
	ad := &Admin{store: store, logger: logger}
	body := fmt.Sprintf(`{"revision":%d,"geo_cn_url":"https://mirror.example/GeoCN.mmdb"}`, store.Config().Revision)
	req := httptest.NewRequest(http.MethodPatch, "/", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	ad.settingsPost(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("settings status=%d body=%s", w.Code, w.Body.String())
	}
	if got := store.Config(); got.GeoCNURL != "https://mirror.example/GeoCN.mmdb" || got.GeoCNHash != "" {
		t.Fatalf("自定义新 URL 不应继承默认摘要: %+v", got)
	}
}

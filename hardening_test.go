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
	for _, tc := range []struct {
		url  string
		want bool
	}{
		{"http://example.test/sub", true}, {"http://example.test/sub/", true}, {"http://example.test/sub/token", true},
		{"http://example.test/subanything", false}, {"http://example.test/sub/../admin", false},
		{"http://example.test/sub/%2e%2e/admin", false}, {"http://example.test/sub/a%2fb", false},
		{"http://example.test/sub//token", false}, {"http://example.test/other", false},
	} {
		equal(t, subscriptionPathAllowed(httptest.NewRequest(http.MethodGet, tc.url, nil), "/sub"), tc.want, tc.url)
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
	must(t, err)
	resp.Body.Close()
	equal(t, <-got, "https", "上游 X-Forwarded-Proto")
}

func TestClientIPMultiHopAndMalformedChain(t *testing.T) {
	r := &Rules{header: "X-Forwarded-For", trusted: compilePrefixes([]string{"127.0.0.0/8", "8.8.8.8"})}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "127.0.0.1:1234"
	req.Header.Set("X-Forwarded-For", "9.9.9.9, 8.8.8.8")
	equal(t, clientIP(req, r), netip.MustParseAddr("9.9.9.9"), "多级受信代理")
	req.Header.Set("X-Forwarded-For", "9.9.9.9, not-an-ip")
	equal(t, clientIP(req, r), netip.MustParseAddr("127.0.0.1"), "畸形链退回直连")
}

func TestDropWithoutHijackerAbortsWithoutResponse(t *testing.T) {
	recovered := func() (v any) {
		defer func() { v = recover() }()
		drop(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil))
		return nil
	}
	equal(t, recovered(), any(http.ErrAbortHandler), "无 Hijacker 中止值")
}

func TestRiskOnlyCountsSuccessfulAllowedSubscriptionPulls(t *testing.T) {
	l := mustLogger(t, t.TempDir())
	defer l.Close()
	now := time.Now().Add(-3 * time.Hour)
	cities := map[string]string{"1.1.1.1": "广东省 深圳市", "2.2.2.2": "广东省 广州市", "3.3.3.3": "浙江省 杭州市", "4.4.4.4": "江苏省 南京市", "5.5.5.5": "四川省 成都市"}
	for ip := range cities {
		for _, add := range []time.Duration{0, 10 * time.Minute} {
			l.Write(&LogEntry{TS: now.Add(add), Token: "good-token-123456", IP: ip, Status: 200, Path: "/sub?token=good-token-123456"})
			l.Write(&LogEntry{TS: now.Add(add), Token: "blocked-token-123456", IP: ip, Status: 200, Path: "/sub?token=blocked-token-123456", Block: "UA黑名单"})
			l.Write(&LogEntry{TS: now.Add(add), Token: "wrong-path-123456", IP: ip, Status: 200, Path: "/other?token=wrong-path-123456"})
			l.Write(&LogEntry{TS: now.Add(add), Token: "failed-upstream-123456", IP: ip, Status: 502, Path: "/sub?token=failed-upstream-123456"})
		}
	}
	out := l.RiskyTokens(func(ip string) string { return cities[ip] }, RiskRules{Window: 6 * time.Hour, MinCities: 5, MinProvinces: 3, MinCityReqs: 2, MinCitySpan: 10 * time.Minute, SubPath: "/sub"}, nil)
	check(t, len(out) == 1 && out[0].Token == "good-token-123456", "只应统计成功放行的规范订阅请求，得到 %+v", out)
}

func TestGeoRiskReadyRequiresCNCityDB(t *testing.T) {
	g := NewGeoIP(filepath.Join(t.TempDir(), "cn.mmdb"), filepath.Join(t.TempDir(), "city.mmdb"))
	check(t, !g.Loaded() && !g.RiskReady(), "空目录不应报告任何 Geo 就绪")
}

func TestStoreUpdateFailureLeavesRuntimeUnchanged(t *testing.T) {
	dir := t.TempDir()
	s := mustStore(t, dir)
	must(t, s.Update(func(c *Config) error { c.Upstream = "https://old.example"; return nil }))
	oldCfg, oldRev := s.Config(), s.Config().Revision
	must(t, os.Chmod(dir, 0o500))
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	check(t, s.Update(func(c *Config) error { c.Upstream = "https://new.example"; return nil }) != nil, "只读目录写盘应失败")
	got := s.Config()
	check(t, got.Upstream == oldCfg.Upstream && got.Revision == oldRev && s.Rules().upstream.String() == "https://old.example", "写盘失败后状态被污染: %+v", got)
}

func TestStoreOptimisticRevisionConflict(t *testing.T) {
	s := mustStore(t, t.TempDir())
	r0 := s.Config().Revision
	must(t, s.UpdateExpected(&r0, func(c *Config) error { c.RatePerMin = 21; return nil }))
	check(t, errors.Is(s.UpdateExpected(&r0, func(c *Config) error { c.RatePerMin = 22; return nil }), ErrRevisionConflict), "旧 revision 应冲突")
	equal(t, s.Config().RatePerMin, 21.0, "冲突后配置")
}

func TestAPIKeyHashingScopesAndRotation(t *testing.T) {
	dir := t.TempDir()
	s := mustStore(t, dir)
	key, _, err := s.CreateAPIKey("reader", []string{ScopeRiskyRead})
	must(t, err)
	_, ok := s.AuthenticateAPIKey(key, ScopeRiskyRead)
	check(t, ok, "只读 Key 应能读取风险")
	_, ok = s.AuthenticateAPIKey(key, ScopeRiskyAck)
	check(t, !ok, "只读 Key 不应具备 ack 权限")
	b, _ := os.ReadFile(filepath.Join(dir, "secrets.json"))
	check(t, !bytes.Contains(b, []byte(key)), "secrets.json 不应保存 API Key 明文")
	newKey, _, err := s.RotateDefaultAPIKey()
	check(t, err == nil && newKey != "", "轮换失败: %v", err)
	_, ok = s.AuthenticateAPIKey(key, ScopeRiskyRead)
	check(t, !ok, "轮换后旧 Key 必须失效")
	_, ok = s.AuthenticateAPIKey(newKey, ScopeRiskyAck)
	check(t, ok, "新默认 Key 应具备 ack 权限")
}

func TestLoginRateStateAndCSRF(t *testing.T) {
	dir := t.TempDir()
	store := mustStore(t, dir)
	must(t, store.SetCredentials("admin", "password123"))
	logger := mustLogger(t, filepath.Join(dir, "logs"))
	defer logger.Close()
	ad := NewAdmin(store, logger, NewCloudIPs(filepath.Join(dir, "cloud.json")), NewGeoIP(filepath.Join(dir, "cn.mmdb"), filepath.Join(dir, "city.mmdb")))
	for i := 0; i < loginMaxFailures; i++ {
		ad.recordLoginFailure("203.0.113.9")
	}
	check(t, ad.loginBlocked("203.0.113.9") > 0, "连续失败后应封禁")
	srv := httptest.NewServer(ad)
	defer srv.Close()
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	_, panel := store.SecretsInfo()
	base := srv.URL + "/" + panel + "/api/"
	login := func(ct string) int {
		req, _ := http.NewRequest(http.MethodPost, base+"login", strings.NewReader(`{"user":"admin","pass":"password123"}`))
		req.Header.Set("Content-Type", ct)
		resp, err := client.Do(req)
		must(t, err)
		resp.Body.Close()
		return resp.StatusCode
	}
	equal(t, login("text/plain"), http.StatusBadRequest, "text/plain 登录")
	equal(t, login("application/json"), http.StatusOK, "正常登录")
	req, _ := http.NewRequest("GET", base+"settings", nil)
	resp, err := client.Do(req)
	must(t, err)
	var settings map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&settings)
	resp.Body.Close()
	pb, _ := json.Marshal(map[string]any{"revision": settings["revision"], "rate_per_min": 31})
	req, _ = http.NewRequest(http.MethodPatch, base+"settings", bytes.NewReader(pb))
	req.Header.Set("Content-Type", "application/json")
	resp, err = client.Do(req)
	must(t, err)
	resp.Body.Close()
	equal(t, resp.StatusCode, http.StatusForbidden, "无 CSRF")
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
	must(t, err)
	resp.Body.Close()
	equal(t, resp.StatusCode, http.StatusOK, "携带 CSRF")
}

func TestImportedLogTimezoneAndTodayAnalysis(t *testing.T) {
	oldLocal := time.Local
	loc, err := time.LoadLocation("Asia/Singapore")
	must(t, err)
	time.Local = loc
	t.Cleanup(func() { time.Local = oldLocal })
	l := mustLogger(t, t.TempDir())
	defer l.Close()
	now := time.Now().In(loc)
	ts := time.Date(now.Year(), now.Month(), now.Day(), 1, 0, 0, 0, loc).UTC()
	b, _ := json.Marshal(LogEntry{TS: ts, IP: "1.2.3.4", Method: "GET", Path: "/sub?token=x", Status: 200, UA: "Clash"})
	_, err = l.Import(string(b))
	must(t, err)
	equal(t, len(l.Query(QueryOpts{Range: "today", Limit: 10})), 1, "今日查询")
	equal(t, l.AnalyzeToday(nil, 3, 3).Total, 1, "今日分析")
}

func TestLogQueryRingAndSizeCapAndRetentionBoundary(t *testing.T) {
	l := mustLogger(t, t.TempDir())
	now := time.Now()
	for i := 0; i < 10; i++ {
		l.Write(&LogEntry{TS: now.Add(time.Duration(i) * time.Millisecond), Token: "t" + string(rune('0'+i)), IP: "1.1.1.1", Status: 200, Path: "/sub"})
	}
	l.Close()
	got := l.Query(QueryOpts{Range: "today", Limit: 3})
	check(t, len(got) == 3 && got[0].Token == "t9" && got[2].Token == "t7", "Query 应保留最新 N 条并倒序: %+v", got)
	capped := mustLogger(t, t.TempDir())
	capped.mu.Lock()
	capped.maxDayBytes = 300
	capped.mu.Unlock()
	for i := 0; i < 20; i++ {
		capped.Write(&LogEntry{TS: now.Add(time.Duration(i) * time.Millisecond), IP: "1.1.1.1", UA: strings.Repeat("x", 100), Status: 200, Path: "/sub"})
	}
	capped.Close()
	check(t, capped.Stats().Dropped > 0, "超过单日上限应记录 dropped")
	clean := mustLogger(t, t.TempDir())
	for _, daysAgo := range []int{4, 5} {
		must(t, os.WriteFile(logFile(clean.dir, time.Now().AddDate(0, 0, -daysAgo).Format(dayFmt)), []byte("{}\n"), 0o600))
	}
	removed, err := clean.Cleanup(5)
	check(t, err == nil && removed == 1, "保留5天应只删除第6日, removed=%d err=%v", removed, err)
}

func TestCloudPrefixTrieAndTruncatedFetch(t *testing.T) {
	c := NewCloudIPs(filepath.Join(t.TempDir(), "cloud.json"))
	c.data["a"] = &providerData{Name: "A", CIDRs: []string{"10.0.0.0/8", "2001:db8::/32", "::ffff:192.0.2.0/120"}}
	c.data["b"] = &providerData{Name: "B", CIDRs: []string{"10.1.0.0/16"}}
	c.rebuild()
	for ip, want := range map[string]string{"10.1.2.3": "B", "10.2.3.4": "A", "2001:db8::1": "A", "192.0.2.1": "A"} {
		equal(t, c.Match(netip.MustParseAddr(ip)), want, ip)
	}
	oldHTTP := cloudHTTP
	t.Cleanup(func() { cloudHTTP = oldHTTP })
	cloudHTTP = &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(strings.Repeat("#", (8<<20)+1)))}, nil
	})}
	_, err := fetchCIDRs("https://example.test/list.txt")
	check(t, err != nil, "超过 8MB 必须报错")
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestConfigUpgradesLegacyUnpinnedSources(t *testing.T) {
	dir := t.TempDir()
	must(t, writeJSONFile(filepath.Join(dir, "config.json"), map[string]any{"geo_cn_url": legacyDefaultGeoCNURL, "geo_db_url": legacyDefaultGeoDBURL, "asn_url_template": legacyDefaultASNTemplate}))
	cfg := mustStore(t, dir).Config()
	check(t, cfg.GeoCNURL == defaultGeoCNURL && cfg.GeoCNHash == defaultGeoCNHash && cfg.GeoDBURL == defaultGeoDBURL && cfg.GeoDBHash == defaultGeoDBHash && cfg.ASNURLTemplate == defaultASNTemplate, "旧数据源应迁移到固定版本: %+v", cfg)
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
	check(t, err != nil && strings.Contains(err.Error(), "SHA-256"), "摘要不匹配必须拒绝安装: %v", err)
	_, statErr := os.Stat(filepath.Join(dir, "cn.mmdb"))
	check(t, os.IsNotExist(statErr), "校验失败不应写入目标库")
}

func TestMachineAPIEnforcesScopes(t *testing.T) {
	dir := t.TempDir()
	store := mustStore(t, dir)
	logger := mustLogger(t, filepath.Join(dir, "logs"))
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
		must(t, err)
		resp.Body.Close()
		return resp.StatusCode
	}
	equal(t, do(http.MethodGet, readKey, ""), http.StatusOK, "read-only GET")
	equal(t, do(http.MethodPost, readKey, `{"tokens":["x"]}`), http.StatusUnauthorized, "read-only ack")
	equal(t, do(http.MethodGet, ackKey, ""), http.StatusUnauthorized, "ack-only GET")
	equal(t, do(http.MethodPost, ackKey, `{"tokens":["x"]}`), http.StatusOK, "ack-only ack")
}

func TestLegacySettingsURLChangeClearsStaleGeoHash(t *testing.T) {
	dir := t.TempDir()
	store := mustStore(t, dir)
	logger := mustLogger(t, filepath.Join(dir, "logs"))
	defer logger.Close()
	ad := &Admin{store: store, logger: logger}
	req := httptest.NewRequest(http.MethodPatch, "/", strings.NewReader(fmt.Sprintf(`{"revision":%d,"geo_cn_url":"https://mirror.example/GeoCN.mmdb"}`, store.Config().Revision)))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	ad.settingsPost(w, req)
	equal(t, w.Code, http.StatusOK, w.Body.String())
	got := store.Config()
	check(t, got.GeoCNURL == "https://mirror.example/GeoCN.mmdb" && got.GeoCNHash == "", "自定义新 URL 不应继承默认摘要: %+v", got)
}

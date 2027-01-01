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
	store := mustStore(t, dir)
	must(t, store.Update(func(c *Config) error {
		c.Upstream, c.SubPath, c.RealIPHeader = upstream, "/sub", "CF-Connecting-IP"
		c.TrustedProxies, c.RatePerMin, c.RateBurst = []string{"127.0.0.0/8", "::1/128"}, 6000, 1000
		if mut != nil {
			mut(c)
		}
		return nil
	}))
	logger := mustLogger(t, filepath.Join(dir, "logs"))
	cloud := NewCloudIPs(filepath.Join(dir, "cloud_ips.json"))
	cloud.data["testcloud"] = &providerData{Name: "测试云", CIDRs: []string{"55.0.0.0/8"}}
	cloud.rebuild()
	return NewGateway(store, logger, cloud), store, logger
}

func TestGatewayChain(t *testing.T) {
	var lastRealIP atomic.Value
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lastRealIP.Store(r.Header.Get("X-Real-IP"))
		_, _ = w.Write([]byte("UPSTREAM_OK"))
	}))
	defer up.Close()
	gw, store, logger := newTestGW(t, up.URL, func(c *Config) {
		c.IPWhitelist, c.IPBlacklist = []Entry{{Value: "10.0.0.1"}}, []Entry{{Value: "10.0.0.0/8"}}
		c.UABan, c.UAAllow, c.TokenBlacklist = []Entry{{Value: "EvilBot"}}, []Entry{{Value: "GoodClient"}}, []Entry{{Value: "watchedtoken"}}
	})
	srv := httptest.NewServer(gw)
	defer srv.Close()
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
	do := func(path, ip, ua string) (*http.Response, error) {
		req, _ := http.NewRequest("GET", srv.URL+path, nil)
		req.Header.Set("CF-Connecting-IP", ip)
		req.Header.Set("User-Agent", ua)
		return client.Do(req)
	}
	wantOK := func(name, path, ip, ua string) {
		t.Helper()
		resp, err := do(path, ip, ua)
		check(t, err == nil, "%s: 应放行却被断连: %v", name, err)
		resp.Body.Close()
		equal(t, resp.StatusCode, 200, name)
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
	check(t, lastRealIP.Load() == "1.2.3.4", "上游收到 X-Real-IP=%q", lastRealIP.Load())
	wantOK("白名单优先", "/anything", "10.0.0.1", "curl/8.0")
	wantDrop("IP黑名单", "/sub?token=a", "10.0.0.2", "Clash/1.0")
	wantDrop("云厂商IP", "/sub?token=a", "55.1.2.3", "Clash/1.0")
	wantDrop("内置UA规则", "/sub?token=a", "2.2.2.2", "curl/8.0")
	wantDrop("自定义UA黑名单", "/sub?token=a", "2.2.2.3", "MyEVILBOT/2.0")
	wantDrop("空UA", "/sub?token=a", "2.2.2.4", "")
	wantOK("UA白名单覆盖内置规则", "/sub?token=a", "2.2.2.5", "GoodClient curl/8.0")
	wantDrop("非订阅路径", "/", "2.2.2.6", "Clash/1.0")
	wantOK("Token黑名单仅监控不拦截", "/sub?token=watchedtoken", "2.2.2.7", "Clash/1.0")
	must(t, store.Update(func(c *Config) error { c.RatePerMin, c.RateBurst = 60, 2; return nil }))
	for i := 1; i <= 2; i++ {
		resp, err := do("/sub?token=a", "7.7.7.7", "Clash/1.0")
		check(t, err == nil && resp.StatusCode == 200, "限速前第%d个请求应放行: %v", i, err)
		resp.Body.Close()
	}
	resp, err := do("/sub?token=a", "7.7.7.7", "Clash/1.0")
	must(t, err)
	equal(t, resp.StatusCode, http.StatusTooManyRequests, "限速状态")
	resp.Body.Close()
	time.Sleep(100 * time.Millisecond)
	entries := logger.Query(QueryOpts{Range: "today", Limit: 1000})
	check(t, len(entries) > 0, "无访问日志")
	found := false
	for _, e := range entries {
		if e.Block == "IP黑名单" {
			found = true
		}
	}
	check(t, found, "日志缺少拦截原因")
	blocked := logger.Query(QueryOpts{Range: "today", Limit: 1000, BlockOnly: true})
	check(t, len(blocked) > 0, "BlockOnly 查询应有结果")
	for _, e := range blocked {
		check(t, e.Block != "", "BlockOnly 返回了放行记录")
	}
	an := logger.AnalyzeToday(nil, 2, 2)
	sum := 0
	for _, hb := range an.Hourly {
		sum += hb.Total
	}
	check(t, sum == an.Total && an.Total == len(entries) && an.UniqIPs > 0, "分析计数错误: %+v", an)
}

func TestParsePrefixLoose(t *testing.T) {
	p, err := parsePrefixLoose("1.2.3.4")
	check(t, err == nil && p.String() == "1.2.3.4/32", "%v %v", p, err)
	_, err = parsePrefixLoose("10.0.0.0/8")
	must(t, err)
	_, err = parsePrefixLoose("abc")
	check(t, err != nil, "非法输入应报错")
}

func TestClientIP(t *testing.T) {
	r := &Rules{header: "X-Forwarded-For", trusted: compilePrefixes([]string{"127.0.0.0/8"})}
	req, _ := http.NewRequest("GET", "/", nil)
	req.RemoteAddr, req.Header["X-Forwarded-For"] = "127.0.0.1:1234", []string{"9.9.9.9, 8.8.8.8"}
	equal(t, clientIP(req, r).String(), "8.8.8.8", "受信来源最右 IP")
	req.RemoteAddr = "1.1.1.1:1234"
	equal(t, clientIP(req, r).String(), "1.1.1.1", "非受信来源连接 IP")
}

func TestLogImportDedupe(t *testing.T) {
	l := mustLogger(t, t.TempDir())
	defer l.Close()
	line := `{"ts":"2024-01-02T03:04:05+08:00","ip":"1.1.1.1","method":"GET","path":"/sub?token=x","status":200,"bytes":10,"ua":"Clash"}`
	a1, err := l.Import(line + "\n" + line)
	check(t, err == nil && a1 == 1, "同批重复应去重, added=%d err=%v", a1, err)
	a2, _ := l.Import(line)
	equal(t, a2, 0, "再次导入应全部去重")
}

func TestExtractToken(t *testing.T) {
	for _, c := range []struct{ url, want string }{
		{"/api/v1/client/subscribe?token=abc", "abc"},
		{"/nowhereOwO/b67c0722c6530ed44043a106e19868d1", "b67c0722c6530ed44043a106e19868d1"},
		{"/nowhereOwO/0ccf3f16f5fdbcec2dcd0c8244c70dd6&flag=meta", "0ccf3f16f5fdbcec2dcd0c8244c70dd6"},
		{"/b67c0722c6530ed44043a106e19868d1", "b67c0722c6530ed44043a106e19868d1"},
		{"/sub/550e8400-e29b-41d4-a716-446655440000", "550e8400-e29b-41d4-a716-446655440000"},
		{"/api/v1/client/subscribe", ""}, {"/sub/short", ""}, {"/", ""},
	} {
		equal(t, extractToken(httptest.NewRequest("GET", c.url, nil)), c.want, c.url)
	}
}

func TestRiskyTokens(t *testing.T) {
	l := mustLogger(t, t.TempDir())
	defer l.Close()
	now := time.Now()
	lookup := func(ip string) string {
		return map[string]string{"1.1.1.1": "广东省 深圳市", "2.2.2.2": "广东省 广州市", "3.3.3.3": "浙江省 杭州市", "4.4.4.4": "江苏省 南京市"}[ip]
	}
	for _, e := range []struct {
		minAgo   int
		ip, user string
	}{
		{50, "1.1.1.1", "tokenAtokenAtokenA"}, {45, "4.4.4.4", "tokenAtokenAtokenA"}, {40, "3.3.3.3", "tokenAtokenAtokenA"},
		{20, "1.1.1.1", "tokenAtokenAtokenA"}, {15, "4.4.4.4", "tokenAtokenAtokenA"}, {10, "3.3.3.3", "tokenAtokenAtokenA"},
		{45, "1.1.1.1", "tokenBtokenBtokenB"}, {35, "9.9.9.9", "tokenBtokenBtokenB"}, {25, "1.1.1.1", "tokenBtokenBtokenB"},
		{600, "1.1.1.1", "tokenCtokenCtokenC"}, {590, "2.2.2.2", "tokenCtokenCtokenC"}, {580, "3.3.3.3", "tokenCtokenCtokenC"},
		{50, "1.1.1.1", "tokenDtokenDtokenD"}, {45, "2.2.2.2", "tokenDtokenDtokenD"}, {30, "1.1.1.1", "tokenDtokenDtokenD"},
		{25, "2.2.2.2", "tokenDtokenDtokenD"}, {5, "1.1.1.1", "tokenDtokenDtokenD"},
	} {
		l.Write(&LogEntry{TS: now.Add(-time.Duration(e.minAgo) * time.Minute), IP: e.ip, Token: e.user, Status: 200, Path: "/sub"})
	}
	l.Close()
	rules := RiskRules{Window: time.Hour, MinCities: 5, MinProvinces: 3, MinCityReqs: 2, MinCitySpan: 10 * time.Minute}
	out := l.RiskyTokens(lookup, rules, nil)
	check(t, len(out) == 1 && out[0].Token == "tokenAtokenAtokenA", "应仅 tokenA 触发风险: %+v", out)
	r := out[0]
	check(t, r.CityCount == 3 && r.EffectiveCityCount == 3 && r.Changes == 5 && r.ProvinceChanges == 5 && r.IPs == 3 && r.Reqs == 6 && len(r.Cities) == 3, "tokenA 统计错误: %+v", r)
	rules.MinCities, rules.MinProvinces = 6, 6
	equal(t, len(l.RiskyTokens(lookup, rules, nil)), 0, "提高阈值后应无风险")
	rules.MinCities, rules.MinProvinces = 5, 3
	equal(t, len(l.RiskyTokens(lookup, rules, map[string]bool{"tokenAtokenAtokenA": true})), 0, "黑名单排除后应为空")
}

func TestRiskyAPIAuth(t *testing.T) {
	dir := t.TempDir()
	store := mustStore(t, dir)
	logger := mustLogger(t, filepath.Join(dir, "logs"))
	defer logger.Close()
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
		must(t, err)
		resp.Body.Close()
		return resp.StatusCode
	}
	equal(t, get(""), 401, "无凭证")
	equal(t, get("wrong-key"), 401, "错误 Key")
	key, _, err := store.RotateDefaultAPIKey()
	check(t, err == nil && key != "", "应能生成 API Key: %v", err)
	equal(t, get(key), 200, "正确 Key")
	ack := func(body string) (int, string) {
		req, _ := http.NewRequest("POST", srv.URL+"/"+panel+"/api/risky/ack", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+key)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		must(t, err)
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	code, body := ack(`{"tokens":["tokenAtokenAtokenA"," "]}`)
	check(t, code == 200 && strings.Contains(body, `"acked":1`), "ack 应成功且 acked=1: %d %s", code, body)
	code, body = ack(`{"tokens":["tokenAtokenAtokenA"]}`)
	check(t, code == 200 && strings.Contains(body, `"acked":0`), "重复 ack 应幂等: %d %s", code, body)
	bl := store.Config().TokenBlacklist
	check(t, len(bl) == 1 && bl[0].Value == "tokenAtokenAtokenA", "ack 后应进入 Token 黑名单: %+v", bl)
	code, _ = ack(`{"tokens":[]}`)
	equal(t, code, 400, "空 tokens")
}

func TestConfigSnapshotRace(t *testing.T) {
	store := mustStore(t, t.TempDir())
	must(t, store.Update(func(c *Config) error { c.IPBlacklist = append(c.IPBlacklist, Entry{Value: "1.2.3.4"}); return nil }))
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 100; i++ {
			_ = store.Update(func(c *Config) error { c.IPBlacklist[0].Remark = "x"; return nil })
		}
	}()
	for i := 0; i < 100; i++ {
		for _, e := range store.Config().IPBlacklist {
			_ = e.Remark
		}
	}
	<-done
}

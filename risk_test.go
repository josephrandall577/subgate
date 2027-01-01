package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type riskTestBlock struct {
	ip, city string
	start    time.Duration
}

func writeRiskBlock(l *Logger, base time.Time, token string, block riskTestBlock) {
	for _, add := range []time.Duration{0, 10 * time.Minute} {
		l.Write(&LogEntry{TS: base.Add(block.start + add), Token: token, IP: block.ip, Status: 200, Path: "/sub"})
	}
}

func riskLookup(blocks []riskTestBlock) func(string) string {
	m := map[string]string{}
	for _, b := range blocks {
		m[b.ip] = b.city
	}
	return func(ip string) string { return m[ip] }
}

func defaultRiskRules() RiskRules {
	return RiskRules{Window: time.Hour, MinCities: 5, MinProvinces: 3, MinCityReqs: 2, MinCitySpan: 10 * time.Minute}
}

func TestRiskyEffectiveCityOrProvinceCounts(t *testing.T) {
	for _, tc := range []struct {
		name                 string
		blocks               []riskTestBlock
		want                 bool
		changes, provChanges int
		cities, provs        int
		effCities, effProvs  int
	}{
		{"同省五个有效城市", []riskTestBlock{{"sz", "广东省 深圳市", 0}, {"gz", "广东省 广州市", 20 * time.Minute}, {"zh", "广东省 珠海市", 40 * time.Minute}, {"fs", "广东省 佛山市", 60 * time.Minute}, {"dg", "广东省 东莞市", 80 * time.Minute}}, true, 4, 0, 5, 1, 5, 1},
		{"三个有效省份", []riskTestBlock{{"sz", "广东省 深圳市", 0}, {"hz", "浙江省 杭州市", 20 * time.Minute}, {"nj", "江苏省 南京市", 40 * time.Minute}}, true, 2, 2, 3, 3, 3, 3},
		{"乱序写入", []riskTestBlock{{"nj", "江苏省 南京市", 40 * time.Minute}, {"sz", "广东省 深圳市", 0}, {"hz", "浙江省 杭州市", 20 * time.Minute}}, true, 2, 2, 3, 3, 3, 3},
		{"同省四个有效城市未达阈值", []riskTestBlock{{"a", "广东省 深圳市", 0}, {"b", "广东省 广州市", 20 * time.Minute}, {"c", "广东省 珠海市", 40 * time.Minute}, {"d", "广东省 佛山市", 60 * time.Minute}}, false, 0, 0, 0, 0, 0, 0},
		{"三个有效城市仅覆盖两个省", []riskTestBlock{{"sz", "广东省 深圳市", 0}, {"gz", "广东省 广州市", 20 * time.Minute}, {"hz", "浙江省 杭州市", 20 * time.Minute}}, false, 0, 0, 0, 0, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := mustLogger(t, t.TempDir())
			defer l.Close()
			base := time.Now().Add(-4 * time.Hour)
			for _, block := range tc.blocks {
				writeRiskBlock(l, base, "test-token", block)
			}
			got := l.RiskyTokens(riskLookup(tc.blocks), RiskRules{Window: 4*time.Hour + 30*time.Minute, MinCities: 5, MinProvinces: 3, MinCityReqs: 2, MinCitySpan: 10 * time.Minute}, nil)
			check(t, (len(got) == 1) == tc.want, "got %+v, want risky=%v", got, tc.want)
			if !tc.want {
				return
			}
			r := got[0]
			check(t, r.Changes == tc.changes && r.ProvinceChanges == tc.provChanges && r.CityCount == tc.cities && r.ProvinceCount == tc.provs && r.EffectiveCityCount == tc.effCities && r.EffectiveProvinceCount == tc.effProvs, "风险统计错误: %+v", r)
		})
	}
}

func TestTwoCityAlternationDoesNotTrigger(t *testing.T) {
	for _, tc := range []struct {
		name, a, b string
		wantProv   int
	}{
		{"同省两城高频交替", "广东省 深圳市", "广东省 广州市", 1},
		{"跨省两城高频交替", "广东省 深圳市", "浙江省 杭州市", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := mustLogger(t, t.TempDir())
			defer l.Close()
			base := time.Now().Add(-2 * time.Hour)
			lookup := map[string]string{"a": tc.a, "b": tc.b}
			for i := 0; i < 12; i++ {
				ip := "a"
				if i%2 == 1 {
					ip = "b"
				}
				l.Write(&LogEntry{TS: base.Add(time.Duration(i) * time.Minute), Token: "two-city", IP: ip, Status: 200, Path: "/sub"})
			}
			rules := RiskRules{Window: 3 * time.Hour, MinCities: 5, MinProvinces: 3, MinCityReqs: 2, MinCitySpan: 10 * time.Minute}
			equal(t, len(l.RiskyTokens(func(ip string) string { return lookup[ip] }, rules, nil)), 0, "两城高频交替不应触发")
			rules.MinCities, rules.MinProvinces = 2, tc.wantProv
			got := l.RiskyTokens(func(ip string) string { return lookup[ip] }, rules, nil)
			check(t, len(got) == 1 && got[0].EffectiveCityCount == 2 && got[0].EffectiveProvinceCount == tc.wantProv, "去重城市/省份计数错误: %+v", got)
			check(t, (tc.wantProv == 1 && got[0].Changes >= 5) || (tc.wantProv == 2 && got[0].ProvinceChanges >= 3), "相邻切换次数错误: %+v", got[0])
		})
	}
}

func TestRiskIgnoresIneffectiveAndUnknownLocations(t *testing.T) {
	l := mustLogger(t, t.TempDir())
	defer l.Close()
	base := time.Now().Add(-2 * time.Hour)
	lookup := map[string]string{"sz": "广东省 深圳市", "gz": "广东省 广州市", "hz": "浙江省 杭州市", "nj": "江苏省 南京市", "cd": "四川省 成都市", "unknown": ""}
	writeRiskBlock(l, base, "token", riskTestBlock{"sz", lookup["sz"], 0})
	writeRiskBlock(l, base, "token", riskTestBlock{"gz", lookup["gz"], 30 * time.Minute})
	for i, ip := range []string{"hz", "nj", "cd", "unknown"} {
		l.Write(&LogEntry{TS: base.Add(time.Duration(12+i*6) * time.Minute), Token: "token", IP: ip, Status: 200, Path: "/sub"})
	}
	got := l.RiskyTokens(func(ip string) string { return lookup[ip] }, RiskRules{Window: 2 * time.Hour, MinCities: 5, MinProvinces: 3, MinCityReqs: 2, MinCitySpan: 10 * time.Minute}, nil)
	equal(t, len(got), 0, "偶发/未知城市不应参与")
}

func TestRiskPerCityMinimumsStillApply(t *testing.T) {
	l := mustLogger(t, t.TempDir())
	defer l.Close()
	base := time.Now().Add(-2 * time.Hour)
	blocks := []riskTestBlock{{"a", "广东省 深圳市", 0}, {"b", "浙江省 杭州市", 20 * time.Minute}, {"c", "江苏省 南京市", 40 * time.Minute}, {"d", "四川省 成都市", 60 * time.Minute}}
	for _, b := range blocks {
		for _, d := range []time.Duration{0, 10*time.Minute - time.Nanosecond} {
			l.Write(&LogEntry{TS: base.Add(b.start + d), Token: "token", IP: b.ip, Status: 200, Path: "/sub"})
		}
	}
	rules := RiskRules{Window: 2*time.Hour + 30*time.Minute, MinCities: 5, MinProvinces: 3, MinCityReqs: 2, MinCitySpan: 10 * time.Minute}
	equal(t, len(l.RiskyTokens(riskLookup(blocks), rules, nil)), 0, "短一纳秒不应成为有效城市")
	rules.MinCitySpan = 10*time.Minute - time.Nanosecond
	got := l.RiskyTokens(riskLookup(blocks), rules, nil)
	check(t, len(got) == 1 && got[0].ProvinceChanges == 3, "满足跨度后应触发跨省规则: %+v", got)
}

func TestRiskyListLimitAndCounts(t *testing.T) {
	l := mustLogger(t, t.TempDir())
	defer l.Close()
	base := time.Now().Add(-8 * time.Hour)
	blocks := make([]riskTestBlock, 0, 35)
	for i := 0; i < 35; i++ {
		blocks = append(blocks, riskTestBlock{fmt.Sprintf("ip-%d", i), fmt.Sprintf("广东省 测试%d市", i), time.Duration(i*12) * time.Minute})
		writeRiskBlock(l, base, "test", blocks[i])
	}
	rules := defaultRiskRules()
	rules.Window = 8*time.Hour + 30*time.Minute
	got := l.RiskyTokens(riskLookup(blocks), rules, nil)
	check(t, len(got) == 1, "expected one risky token, got %+v", got)
	r := got[0]
	check(t, r.CityCount == 35 && r.ProvinceCount == 1 && r.EffectiveCityCount == 35 && r.EffectiveProvinceCount == 1 && r.Changes == 34 && r.ProvinceChanges == 0 && len(r.Cities) == 30 && len(r.EffectiveCities) == 30 && len(r.Provinces) == 1, "截断影响统计: %+v", r)
}

func TestProvinceOfCity(t *testing.T) {
	for city, want := range map[string]string{"广东省 深圳市": "广东", "中国 浙江 杭州": "浙江", "上海市": "上海", "中国 北京": "北京", "内蒙古自治区 呼和浩特市": "内蒙古", "新疆维吾尔自治区 乌鲁木齐市": "新疆", "广西壮族自治区 南宁市": "广西"} {
		equal(t, provinceOfCity(city), want, city)
	}
}

func TestRiskyWindowAndOrdering(t *testing.T) {
	l := mustLogger(t, t.TempDir())
	defer l.Close()
	base := time.Now().Add(-50 * time.Minute)
	lookup := func(ip string) string { return "广东省 " + ip + "市" }
	for _, spec := range []struct {
		token  string
		cities int
		start  time.Duration
	}{{"b", 6, 0}, {"a", 6, 0}, {"c", 7, 0}, {"expired", 7, -2 * time.Hour}, {"excluded", 7, 0}} {
		for c := 0; c < spec.cities; c++ {
			writeRiskBlock(l, base, spec.token, riskTestBlock{fmt.Sprintf("%s-city-%d", spec.token, c), fmt.Sprintf("广东省 %s市%d", spec.token, c), spec.start + time.Duration(c*4)*time.Minute})
		}
	}
	got := l.RiskyTokens(lookup, defaultRiskRules(), map[string]bool{"excluded": true})
	check(t, len(got) == 3 && got[0].Token == "c" && got[1].Token == "a" && got[2].Token == "b", "窗口/黑名单/排序错误: %+v", got)
}

func TestRiskConfigUpgrade(t *testing.T) {
	dir := t.TempDir()
	must(t, writeJSONFile(filepath.Join(dir, "config.json"), map[string]any{"risk_city_changes": 4}))
	c := mustStore(t, dir).Config()
	check(t, c.RiskCityChanges == 4 && c.RiskProvinceChanges == 3 && c.RiskCityMinReqs == 2 && c.RiskCityMinSpanMin == 10, "升级默认值错误: %+v", c)
	d := defaultConfig()
	check(t, d.RiskWindowMin == 1440 && d.RiskCityChanges == 5 && d.RiskProvinceChanges == 3 && d.RiskCityMinReqs == 2 && d.RiskCityMinSpanMin == 10, "新安装默认值错误: %+v", d)
}

func TestRiskSettingsAndAPI(t *testing.T) {
	_, store, logger := newTestGW(t, "https://example.com", nil)
	defer logger.Close()
	ad := &Admin{store: store, logger: logger, geo: NewGeoIP(filepath.Join(t.TempDir(), "cn.mmdb"), filepath.Join(t.TempDir(), "city.mmdb"))}
	settings := func() map[string]any {
		w := httptest.NewRecorder()
		ad.settingsGet(w, httptest.NewRequest("GET", "/", nil))
		var body map[string]any
		must(t, json.Unmarshal(w.Body.Bytes(), &body))
		return body
	}
	post := func(body map[string]any, want int) {
		t.Helper()
		body["revision"] = settings()["revision"]
		b, _ := json.Marshal(body)
		w := httptest.NewRecorder()
		req := httptest.NewRequest("POST", "/", strings.NewReader(string(b)))
		req.Header.Set("Content-Type", "application/json")
		ad.settingsPost(w, req)
		equal(t, w.Code, want, w.Body.String())
	}
	body := settings()
	check(t, body["risk_province_changes"] == float64(3) && body["risk_city_min_reqs"] == float64(2) && body["risk_city_min_span_min"] == float64(10), "未返回风险参数: %+v", body)
	body["risk_province_changes"], body["risk_city_min_reqs"], body["risk_city_min_span_min"] = 4, 3, 15
	post(body, http.StatusOK)
	for _, f := range []string{"risk_province_changes", "risk_city_min_reqs", "risk_city_min_span_min"} {
		delete(body, f)
	}
	post(body, http.StatusOK)
	c := mustStore(t, store.dir).Config()
	check(t, c.RiskProvinceChanges == 4 && c.RiskCityMinReqs == 3 && c.RiskCityMinSpanMin == 15, "设置未持久化或被覆盖: %+v", c)
	for _, field := range []string{"risk_province_changes", "risk_city_min_reqs", "risk_city_min_span_min"} {
		for _, invalid := range []int{0, -1} {
			body[field] = invalid
			post(body, http.StatusBadRequest)
		}
		delete(body, field)
	}
	w := httptest.NewRecorder()
	ad.risky(w, httptest.NewRequest("GET", "/", nil))
	var result struct {
		MinCities    int          `json:"min_cities"`
		MinProvinces int          `json:"min_provinces"`
		MinReqs      int          `json:"min_city_reqs"`
		MinSpan      int          `json:"min_city_span_min"`
		Tokens       []RiskyToken `json:"tokens"`
	}
	must(t, json.Unmarshal(w.Body.Bytes(), &result))
	check(t, result.MinCities == 5 && result.MinProvinces == 4 && result.MinReqs == 3 && result.MinSpan == 15 && result.Tokens != nil, "风险 API 口径错误: %s", w.Body.String())
}

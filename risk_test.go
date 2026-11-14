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

func TestRiskyEffectiveCities(t *testing.T) {
	// 所有请求均在窗口内；倒序写入也必须按真实首末时间计算跨度。
	for _, tc := range []struct {
		name         string
		cities, reqs int
		span         time.Duration
		minReqs      int
		minSpan      time.Duration
		want         bool
	}{
		{"四城持续拉取", 4, 2, 10 * time.Minute, 2, 10 * time.Minute, true},
		{"三城正常出行", 3, 2, 20 * time.Minute, 2, 10 * time.Minute, false},
		{"四城各一次", 4, 1, 0, 2, 10 * time.Minute, false},
		{"四城短时重试", 4, 8, time.Minute, 2, 10 * time.Minute, false},
		{"跨度差一纳秒", 4, 2, 10*time.Minute - time.Nanosecond, 2, 10 * time.Minute, false},
		{"提高每城请求数", 4, 2, 10 * time.Minute, 3, 10 * time.Minute, false},
		{"提高每城跨度", 4, 2, 10 * time.Minute, 2, 11 * time.Minute, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l, err := NewLogger(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			base := time.Now().Add(-40 * time.Minute)
			for c := 0; c < tc.cities; c++ {
				for n := tc.reqs - 1; n >= 0; n-- {
					offset := time.Duration(0)
					if tc.reqs > 1 {
						offset = tc.span * time.Duration(n) / time.Duration(tc.reqs-1)
					}
					l.Write(&LogEntry{TS: base.Add(offset), Token: "test", IP: fmt.Sprint(c), Block: "UA黑名单"})
				}
			}
			// 额外的偶发城市与境外/未知城市不应变成有效城市。
			l.Write(&LogEntry{TS: base, Token: "test", IP: "occasional"})
			l.Write(&LogEntry{TS: base, Token: "test", IP: "unknown"})
			l.Write(&LogEntry{TS: base.Add(15 * time.Minute), Token: "test", IP: "unknown"})
			lookup := func(ip string) string {
				if ip == "unknown" {
					return ""
				}
				return ip
			}
			got := l.RiskyTokens(lookup, time.Hour, 4, tc.minReqs, tc.minSpan, nil)
			if (len(got) == 1) != tc.want {
				t.Fatalf("got %+v, want risky=%v", got, tc.want)
			}
			if tc.want {
				r := got[0]
				if r.CityCount != tc.cities+1 || r.EffectiveCityCount != tc.cities || len(r.EffectiveCities) != tc.cities {
					t.Fatalf("原始/有效城市统计错误: %+v", r)
				}
				if !r.FirstTS.Equal(base) || !r.LastTS.Equal(base.Add(15*time.Minute)) {
					t.Fatalf("首末请求时间错误: %+v", r)
				}
			}
		})
	}
}

func TestRiskyWindowAndOrdering(t *testing.T) {
	l, err := NewLogger(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	now := time.Now()
	for _, token := range []string{"b", "a", "c", "expired", "excluded"} {
		cities := 4
		if token == "c" {
			cities = 5
		}
		for c := 0; c < cities; c++ {
			first := now.Add(-30 * time.Minute)
			if token == "expired" {
				first = now.Add(-2 * time.Hour)
			}
			for _, ts := range []time.Time{first, now.Add(-15 * time.Minute)} {
				l.Write(&LogEntry{TS: ts, Token: token, IP: fmt.Sprint(c)})
			}
		}
	}
	got := l.RiskyTokens(func(ip string) string { return ip }, time.Hour, 4, 2, 10*time.Minute, map[string]bool{"excluded": true})
	if len(got) != 3 || got[0].Token != "c" || got[1].Token != "a" || got[2].Token != "b" {
		t.Fatalf("窗口/黑名单/排序错误: %+v", got)
	}
}

func TestRiskyCityListLimit(t *testing.T) {
	l, err := NewLogger(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	now := time.Now()
	// 前30个城市均为偶发；有效列表不应被原始列表截断影响。
	for c := 0; c < 65; c++ {
		l.Write(&LogEntry{TS: now.Add(-30 * time.Minute), Token: "test", IP: fmt.Sprint(c)})
		if c >= 30 {
			l.Write(&LogEntry{TS: now.Add(-20 * time.Minute), Token: "test", IP: fmt.Sprint(c)})
		}
	}
	got := l.RiskyTokens(func(ip string) string { return ip }, time.Hour, 4, 2, 10*time.Minute, nil)
	if len(got) != 1 || got[0].CityCount != 65 || got[0].EffectiveCityCount != 35 || len(got[0].Cities) != 30 || len(got[0].EffectiveCities) != 30 || got[0].EffectiveCities[0] != "30" {
		t.Fatalf("城市列表截断影响判定: %+v", got)
	}
}

func TestRiskConfigUpgrade(t *testing.T) {
	dir := t.TempDir()
	// 模拟旧版配置，保留已设置的城市阈值，仅补齐新参数。
	if err := writeJSONFile(filepath.Join(dir, "config.json"), map[string]any{"risk_city_changes": 3}); err != nil {
		t.Fatal(err)
	}
	store, err := LoadStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	c := store.Config()
	if c.RiskCityChanges != 3 || c.RiskCityMinReqs != 2 || c.RiskCityMinSpanMin != 10 {
		t.Fatalf("升级默认值错误: %+v", c)
	}
	c = defaultConfig()
	if c.RiskWindowMin != 1440 || c.RiskCityChanges != 4 || c.RiskCityMinReqs != 2 || c.RiskCityMinSpanMin != 10 {
		t.Fatalf("新安装默认值错误: %+v", c)
	}
}

func TestRiskSettingsAndAPI(t *testing.T) {
	_, store, logger := newTestGW(t, "https://example.com", nil)
	defer logger.Close()
	ad := &Admin{store: store, logger: logger, geo: NewGeoIP(filepath.Join(t.TempDir(), "cn.mmdb"), filepath.Join(t.TempDir(), "city.mmdb"))}
	settings := func() map[string]any {
		w := httptest.NewRecorder()
		ad.settingsGet(w, httptest.NewRequest("GET", "/", nil))
		var body map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		return body
	}
	post := func(body map[string]any, want int) {
		t.Helper()
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		ad.settingsPost(w, httptest.NewRequest("POST", "/", strings.NewReader(string(b))))
		if w.Code != want {
			t.Fatalf("settings status=%d, want=%d: %s", w.Code, want, w.Body.String())
		}
	}
	body := settings()
	if body["risk_city_min_reqs"] != float64(2) || body["risk_city_min_span_min"] != float64(10) {
		t.Fatalf("未返回新增参数: %+v", body)
	}
	body["risk_city_min_reqs"], body["risk_city_min_span_min"] = 3, 15
	post(body, http.StatusOK)
	// 旧客户端缺失字段时不得覆盖已有配置。
	delete(body, "risk_city_min_reqs")
	delete(body, "risk_city_min_span_min")
	post(body, http.StatusOK)
	reloaded, err := LoadStore(store.dir)
	if err != nil {
		t.Fatal(err)
	}
	c := reloaded.Config()
	if c.RiskCityMinReqs != 3 || c.RiskCityMinSpanMin != 15 {
		t.Fatalf("设置未持久化或被旧客户端覆盖: %+v", c)
	}
	for _, field := range []string{"risk_city_min_reqs", "risk_city_min_span_min"} {
		for _, invalid := range []int{0, -1} {
			body[field] = invalid
			post(body, http.StatusBadRequest)
		}
		delete(body, field)
	}
	w := httptest.NewRecorder()
	ad.risky(w, httptest.NewRequest("GET", "/", nil))
	var result struct {
		MinCities int          `json:"min_cities"`
		MinReqs   int          `json:"min_city_reqs"`
		MinSpan   int          `json:"min_city_span_min"`
		Tokens    []RiskyToken `json:"tokens"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if result.MinCities != 4 || result.MinReqs != 3 || result.MinSpan != 15 || result.Tokens == nil || len(result.Tokens) != 0 {
		t.Fatalf("风险 API 口径错误: %s", w.Body.String())
	}
}

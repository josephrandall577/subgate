package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func patchSettings(t *testing.T, ad *Admin, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPatch, "/", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	ad.settingsPost(w, req)
	return w
}

func TestSettingsGetIncludesRevisionZero(t *testing.T) {
	store := mustStore(t, t.TempDir())
	logger := mustLogger(t, filepath.Join(t.TempDir(), "logs"))
	defer logger.Close()
	w := httptest.NewRecorder()
	(&Admin{store: store, logger: logger}).settingsGet(w, httptest.NewRequest(http.MethodGet, "/", nil))
	var body map[string]json.RawMessage
	must(t, json.Unmarshal(w.Body.Bytes(), &body))
	raw, ok := body["revision"]
	check(t, ok && string(raw) == "0", "revision=0 必须显式返回: %s", w.Body.String())
}

func TestSettingsPatchRejectsWrongTypesAndPreservesStringSemantics(t *testing.T) {
	store := mustStore(t, t.TempDir())
	logger := mustLogger(t, filepath.Join(t.TempDir(), "logs"))
	defer logger.Close()
	ad := &Admin{store: store, logger: logger}
	rev := store.Config().Revision
	w := patchSettings(t, ad, fmt.Sprintf(`{"revision":%d,"upstream":"  https://trim.example  ","geo_cn_url":" https://mirror.example/GeoCN.mmdb ","unknown":true}`, rev))
	equal(t, w.Code, http.StatusOK, w.Body.String())
	cfg := store.Config()
	check(t, cfg.Upstream == "https://trim.example" && cfg.GeoCNURL == "https://mirror.example/GeoCN.mmdb" && cfg.GeoCNHash == "", "字符串裁剪或摘要清理不一致: %+v", cfg)
	before := cfg
	rev = cfg.Revision
	w = patchSettings(t, ad, fmt.Sprintf(`{"revision":%d,"rate_per_min":"abc"}`, rev))
	equal(t, w.Code, http.StatusBadRequest, w.Body.String())
	check(t, store.Config().RatePerMin == before.RatePerMin && store.Config().Revision == before.Revision, "类型错误不得修改配置")
	w = patchSettings(t, ad, fmt.Sprintf(`{"revision":%d,"upstream":null}`, rev))
	equal(t, w.Code, http.StatusOK, w.Body.String())
	equal(t, store.Config().Upstream, before.Upstream, "null 应视为未提供")
}

func TestAPIKeyPersistenceErrorsKeepState(t *testing.T) {
	dir := t.TempDir()
	store := mustStore(t, dir)
	key, _, err := store.CreateAPIKey("keep", []string{ScopeRiskyRead})
	must(t, err)
	must(t, os.Chmod(dir, 0o500))
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	removed, err := store.RevokeAPIKey(store.APIKeyMetadata()[0].ID)
	check(t, !removed && err != nil, "撤销写盘失败应返回 false, err=%v removed=%v", err, removed)
	_, ok := store.AuthenticateAPIKey(key, ScopeRiskyRead)
	check(t, ok, "撤销写盘失败后内存状态应保留")
	rotated, meta, err := store.RotateDefaultAPIKey()
	check(t, rotated == "" && meta.ID == "" && err != nil, "轮换写盘失败不得返回明文: key=%q meta=%+v err=%v", rotated, meta, err)
	_, ok = store.AuthenticateAPIKey(key, ScopeRiskyRead)
	check(t, ok, "轮换写盘失败后旧 Key 应继续有效")
}

func TestLogQueryPagination(t *testing.T) {
	l := mustLogger(t, t.TempDir())
	defer l.Close()
	base := time.Now()
	for i := 0; i < 125; i++ {
		l.Write(&LogEntry{TS: base.Add(time.Duration(i) * time.Millisecond), IP: "1.1.1.1", Token: fmt.Sprintf("t%03d", i), Status: 200, Path: "/sub"})
	}
	l.Close()
	p1, total, more := l.QueryPage(QueryOpts{Range: "today", Limit: 50})
	check(t, len(p1) == 50 && total == 125 && more && p1[0].Token == "t124" && p1[49].Token == "t075", "第一页错误: len=%d total=%d more=%v", len(p1), total, more)
	p2, _, more := l.QueryPage(QueryOpts{Range: "today", Limit: 50, Offset: 50})
	check(t, len(p2) == 50 && more && p2[0].Token == "t074" && p2[49].Token == "t025", "第二页错误: len=%d more=%v", len(p2), more)
	p3, _, more := l.QueryPage(QueryOpts{Range: "today", Limit: 50, Offset: 100})
	check(t, len(p3) == 25 && !more && p3[0].Token == "t024" && p3[24].Token == "t000", "第三页错误: len=%d more=%v", len(p3), more)
	p4, _, more := l.QueryPage(QueryOpts{Range: "today", Limit: 50, Offset: 125})
	check(t, len(p4) == 0 && !more, "越界游标应返回空页")
}

func TestLogsAPICursorPagination(t *testing.T) {
	dir := t.TempDir()
	logger := mustLogger(t, dir)
	defer logger.Close()
	now := time.Now()
	for i := 0; i < 5; i++ {
		logger.Write(&LogEntry{TS: now.Add(time.Duration(i) * time.Millisecond), IP: "1.1.1.1", Token: fmt.Sprintf("t%d", i), Status: 200, Path: "/sub"})
	}
	ad := &Admin{store: mustStore(t, dir), logger: logger, geo: NewGeoIP(filepath.Join(dir, "cn.mmdb"), filepath.Join(dir, "city.mmdb"))}
	get := func(query string) (int, map[string]any) {
		w := httptest.NewRecorder()
		ad.logsGet(w, httptest.NewRequest(http.MethodGet, "/?"+query, nil))
		var body map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &body)
		return w.Code, body
	}
	code, body := get("range=today&limit=2")
	check(t, code == http.StatusOK && body["total"] == float64(5) && body["next_cursor"] == "2" && len(body["entries"].([]any)) == 2, "第一页 API 错误: %v", body)
	code, body = get("range=today&limit=2&cursor=2")
	check(t, code == http.StatusOK && body["next_cursor"] == "4" && len(body["entries"].([]any)) == 2, "第二页 API 错误: %v", body)
	code, body = get("range=today&limit=2&cursor=4")
	check(t, code == http.StatusOK && body["next_cursor"] == nil && len(body["entries"].([]any)) == 1, "最后一页 API 错误: %v", body)
	code, _ = get("range=today&limit=2&cursor=-1")
	equal(t, code, http.StatusBadRequest, "非法 cursor")
}

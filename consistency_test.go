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

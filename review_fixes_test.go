package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLoadStoreReadOnlyAndHealthcheckDoNotWrite(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "fresh")
	check(t, runHealthcheck(missing) != nil, "未初始化的数据目录不应通过健康检查")
	_, err := os.Stat(missing)
	check(t, os.IsNotExist(err), "健康检查不应创建数据目录: %v", err)
	dir := t.TempDir()
	s := mustStore(t, dir)
	cfg := s.Config()
	cfg.GeoCNURL, cfg.GeoCNHash = legacyDefaultGeoCNURL, ""
	must(t, writeJSONFile(filepath.Join(dir, "config.json"), cfg))
	sec := cloneSecrets(s.sec)
	sec.APIKey = "sg_legacy_plaintext"
	must(t, writeJSONFile(filepath.Join(dir, "secrets.json"), sec))
	configBefore, _ := os.ReadFile(filepath.Join(dir, "config.json"))
	secretsBefore, _ := os.ReadFile(filepath.Join(dir, "secrets.json"))
	ro, err := LoadStoreReadOnly(dir)
	must(t, err)
	got := ro.Config()
	check(t, got.GeoCNURL == defaultGeoCNURL && got.GeoCNHash == defaultGeoCNHash, "只读加载应在内存中补齐默认值: %+v", got)
	check(t, ro.sec.APIKey == "" && len(ro.sec.APIKeys) >= 2 && ro.sec.APIKeys[len(ro.sec.APIKeys)-1].Hash == hashAPIKey("sg_legacy_plaintext"), "只读加载应迁移旧 Key 但不写盘: %+v", ro.sec)
	configAfter, _ := os.ReadFile(filepath.Join(dir, "config.json"))
	secretsAfter, _ := os.ReadFile(filepath.Join(dir, "secrets.json"))
	check(t, bytes.Equal(configBefore, configAfter) && bytes.Equal(secretsBefore, secretsAfter), "只读加载不得重写配置文件")
}

func TestDefaultAPIKeyGeneratedOnceAndReturned(t *testing.T) {
	dir := t.TempDir()
	sec, key, err := writeSecrets(dir, "admin", "password123", "panel")
	must(t, err)
	check(t, strings.HasPrefix(key, "sg_") && len(sec.APIKeys) == 1 && sec.APIKeys[0].Hash == hashAPIKey(key) && sec.APIKey == "", "默认 Key 返回/落盘不符: key=%q sec=%+v", key, sec)
	b, err := os.ReadFile(filepath.Join(dir, "secrets.json"))
	must(t, err)
	check(t, !bytes.Contains(b, []byte(key)), "secrets.json 不得保存默认 API Key 明文")
}

func TestLogTotalCapEnforcedWhileActiveFileGrows(t *testing.T) {
	dir := t.TempDir()
	l := mustLogger(t, dir)
	defer l.Close()
	oldPath := logFile(dir, time.Now().AddDate(0, 0, -2).Format(dayFmt))
	must(t, os.WriteFile(oldPath, bytes.Repeat([]byte("x"), 400), 0o600))
	l.mu.Lock()
	l.maxDayBytes, l.maxTotalBytes = 1<<20, 500
	l.mu.Unlock()
	now := time.Now()
	l.Write(&LogEntry{TS: now, IP: "1.2.3.4", Method: "GET", Path: "/sub", Status: 200, UA: strings.Repeat("u", 200)})
	_, err := os.Stat(oldPath)
	check(t, os.IsNotExist(err), "活动文件写入超总上限后应立即淘汰最旧文件: %v", err)
	fi, err := os.Stat(logFile(dir, now.Format(dayFmt)))
	check(t, err == nil && fi.Size() > 0 && fi.Size() <= 500, "淘汰后应保留当前日志且不超上限: %v", err)
}

func TestSettingsRestoringDefaultGeoURLClearsCustomHash(t *testing.T) {
	for _, tc := range []struct {
		name, urlField, hashField, customURL, customHash, defaultURL, defaultHash string
		read                                                                      func(Config) (string, string)
	}{
		{"GeoCN", "geo_cn_url", "geo_cn_sha256", "https://mirror.example/GeoCN.mmdb", strings.Repeat("a", 64), defaultGeoCNURL, defaultGeoCNHash, func(c Config) (string, string) { return c.GeoCNURL, c.GeoCNHash }},
		{"GeoIP", "geo_db_url", "geo_db_sha256", "https://mirror.example/GeoLite2-City.mmdb", strings.Repeat("b", 64), defaultGeoDBURL, defaultGeoDBHash, func(c Config) (string, string) { return c.GeoDBURL, c.GeoDBHash }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			store := mustStore(t, dir)
			must(t, store.Update(func(c *Config) error {
				if tc.urlField == "geo_cn_url" {
					c.GeoCNURL, c.GeoCNHash = tc.customURL, tc.customHash
				} else {
					c.GeoDBURL, c.GeoDBHash = tc.customURL, tc.customHash
				}
				return nil
			}))
			logger := mustLogger(t, filepath.Join(dir, "logs"))
			defer logger.Close()
			ad := &Admin{store: store, logger: logger}
			body, _ := json.Marshal(map[string]any{"revision": store.Config().Revision, tc.urlField: tc.defaultURL})
			req := httptest.NewRequest(http.MethodPatch, "/", bytes.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			ad.settingsPost(w, req)
			equal(t, w.Code, http.StatusOK, w.Body.String())
			url, hash := tc.read(store.Config())
			check(t, url == tc.defaultURL && hash == tc.defaultHash, "恢复默认地址后摘要错误: url=%q hash=%q", url, hash)
		})
	}
}

func TestCloudLoadErrorClearedAfterSuccessfulRefresh(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cloud_ips.json")
	must(t, os.WriteFile(path, []byte("{broken"), 0o600))
	c := NewCloudIPs(path)
	check(t, c.LoadError() != "", "损坏的缓存应记录加载错误")
	oldHTTP := cloudHTTP
	t.Cleanup(func() { cloudHTTP = oldHTTP })
	cloudHTTP = &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("10.0.0.0/8\n2001:db8::/32\n"))}, nil
	})}
	c.Refresh(defaultASNTemplate)
	check(t, c.LoadError() == "" && NewCloudIPs(path).LoadError() == "", "成功刷新并写回有效缓存后应清除加载错误: %q", c.LoadError())
}

func TestLogsImportExtendsAdminReadAndWriteDeadlines(t *testing.T) {
	dir := t.TempDir()
	logger := mustLogger(t, filepath.Join(dir, "logs"))
	defer logger.Close()
	ad := &Admin{logger: logger}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(ad.logsImport))
	srv.Config.ReadTimeout, srv.Config.WriteTimeout = 400*time.Millisecond, 500*time.Millisecond
	srv.Start()
	defer srv.Close()
	line := fmt.Sprintf("{\"ts\":%q,\"ip\":\"1.2.3.4\",\"method\":\"GET\",\"path\":\"/sub\",\"status\":200,\"bytes\":0,\"ua\":\"x\"}\n", time.Now().UTC().Format(time.RFC3339Nano))
	pr, pw := io.Pipe()
	go func() {
		defer pw.Close()
		for i := 0; i < len(line); i += 10 {
			end := min(i+10, len(line))
			if _, err := pw.Write([]byte(line[i:end])); err != nil {
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
	}()
	req, _ := http.NewRequest(http.MethodPost, srv.URL, pr)
	req.Header.Set("Content-Type", "application/octet-stream")
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	must(t, err)
	defer resp.Body.Close()
	var result struct{ Added int }
	must(t, json.NewDecoder(resp.Body).Decode(&result))
	check(t, resp.StatusCode == http.StatusOK && result.Added == 1, "导入应成功: status=%d result=%+v", resp.StatusCode, result)
}

type deadlineResponseRecorder struct {
	header    http.Header
	body      bytes.Buffer
	deadlines []time.Time
}

func (r *deadlineResponseRecorder) Header() http.Header         { return r.header }
func (r *deadlineResponseRecorder) WriteHeader(int)             {}
func (r *deadlineResponseRecorder) Write(p []byte) (int, error) { return r.body.Write(p) }
func (r *deadlineResponseRecorder) SetWriteDeadline(d time.Time) error {
	r.deadlines = append(r.deadlines, d)
	return nil
}

func TestLogsExportUsesDedicatedWriteDeadline(t *testing.T) {
	dir := t.TempDir()
	logger := mustLogger(t, dir)
	defer logger.Close()
	data := bytes.Repeat([]byte("x"), 128<<10)
	must(t, os.WriteFile(logFile(dir, time.Now().Format(dayFmt)), data, 0o600))
	rec := &deadlineResponseRecorder{header: make(http.Header)}
	before := time.Now()
	(&Admin{logger: logger}).logsExport(rec, httptest.NewRequest(http.MethodGet, "/?range=today", nil))
	equal(t, rec.body.Len(), len(data), "导出字节数")
	check(t, len(rec.deadlines) > 0, "日志导出必须设置独立的写截止时间")
	for _, deadline := range rec.deadlines {
		check(t, !deadline.Before(before.Add(time.Minute)), "导出写截止时间未使用独立长超时: %v", deadline)
	}
}

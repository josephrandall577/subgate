package main

import (
	"crypto/subtle"
	"crypto/tls"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

//go:embed admin.html
var adminHTML []byte

const (
	sessionTTL         = 24 * time.Hour
	loginFailWindow    = 15 * time.Minute
	loginMaxFailures   = 10
	loginBlockDuration = 15 * time.Minute
	maxJSONBodyBytes   = 10 << 20
	// 大日志传输使用按读写进度续期的空闲超时，不再受管理端全局 30s/2m 总时长限制。
	logTransferIdleTimeout = 2 * time.Minute
)

type adminSession struct {
	exp  time.Time
	csrf string
}

type loginAttempt struct {
	failures     int
	windowStart  time.Time
	blockedUntil time.Time
}

type Admin struct {
	store         *Store
	logger        *Logger
	cloud         *CloudIPs
	geo           *GeoIP
	prefix        string
	mu            sync.Mutex
	sessions      map[string]adminSession
	loginMu       sync.Mutex
	loginAttempts map[string]*loginAttempt
	bcryptSem     chan struct{}
	mux           *http.ServeMux
}

func NewAdmin(store *Store, logger *Logger, cloud *CloudIPs, geo *GeoIP) *Admin {
	_, panel := store.SecretsInfo()
	a := &Admin{
		store: store, logger: logger, cloud: cloud, geo: geo, prefix: "/" + panel,
		sessions: map[string]adminSession{}, loginAttempts: map[string]*loginAttempt{},
		bcryptSem: make(chan struct{}, 4),
	}
	p := a.prefix
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+p, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, p+"/", http.StatusFound)
	})
	mux.HandleFunc("GET "+p+"/{$}", a.ui)
	mux.HandleFunc("GET "+p+"/api/meta", a.meta)
	mux.HandleFunc("POST "+p+"/api/login", a.login)
	reg := func(pat string, h http.HandlerFunc) { mux.Handle(pat, a.auth(h)) }
	reg("POST "+p+"/api/logout", a.logout)
	reg("GET "+p+"/api/logs", a.logsGet)
	reg("GET "+p+"/api/logs/export", a.logsExport)
	reg("POST "+p+"/api/logs/import", a.logsImport)
	reg("POST "+p+"/api/logs/cleanup", a.logsCleanup)
	reg("GET "+p+"/api/analysis", a.analysis)
	reg("GET "+p+"/api/lists", a.listsGet)
	reg("POST "+p+"/api/lists/add", a.listsAdd)
	reg("POST "+p+"/api/lists/del", a.listsDel)
	reg("POST "+p+"/api/lists/import", a.listsImport)
	reg("GET "+p+"/api/lists/export", a.listsExport)
	reg("GET "+p+"/api/settings", a.settingsGet)
	reg("POST "+p+"/api/settings", a.settingsPost)
	reg("PATCH "+p+"/api/settings", a.settingsPost)
	reg("POST "+p+"/api/password", a.passwordPost)
	reg("POST "+p+"/api/apikeys/create", a.apiKeyCreate)
	reg("POST "+p+"/api/apikeys/revoke", a.apiKeyRevoke)
	reg("POST "+p+"/api/apikeys/rotate", a.apiKeyRotate)
	reg("GET "+p+"/api/health", a.health)
	reg("GET "+p+"/api/cloudips", a.cloudGet)
	reg("POST "+p+"/api/cloudips/refresh", a.cloudRefresh)
	reg("GET "+p+"/api/geoip", a.geoGet)
	reg("POST "+p+"/api/geoip/refresh", a.geoRefresh)
	mux.Handle("GET "+p+"/api/risky", a.keyOrAuth(ScopeRiskyRead, a.risky))        // 后台会话或只读/读写 API Key
	mux.Handle("POST "+p+"/api/risky/ack", a.keyOrAuth(ScopeRiskyAck, a.riskyAck)) // 需要 ack 作用域
	reg("GET "+p+"/api/certinfo", a.certInfo)
	// 隐藏路径之外的一切访问：静默断连，不提示
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { drop(w, r) })
	a.mux = mux
	return a
}

func (a *Admin) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'")
	if a.store.Config().SecureCookies {
		w.Header().Set("Strict-Transport-Security", "max-age=31536000")
	}
	a.mux.ServeHTTP(w, r)
}

func jsonOK(w http.ResponseWriter, v any) { writeJSON(w, http.StatusOK, v) }
func jsonErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}
func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if code != http.StatusOK {
		w.WriteHeader(code)
	}
	_ = json.NewEncoder(w).Encode(v)
}

func readJSON(w http.ResponseWriter, r *http.Request, v any) error {
	mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mt != "application/json" {
		return fmt.Errorf("Content-Type 必须为 application/json")
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxJSONBodyBytes))
	if err := dec.Decode(v); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return fmt.Errorf("请求体只能包含一个 JSON 值")
		}
		return err
	}
	return nil
}

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	if err := readJSON(w, r, v); err != nil {
		jsonErr(w, http.StatusBadRequest, "参数错误")
		return false
	}
	return true
}

func setConnDeadline(set func(time.Time) error, timeout time.Duration) error {
	if set == nil {
		return nil
	}
	if err := set(time.Now().Add(timeout)); err != nil && !errors.Is(err, http.ErrNotSupported) {
		return err
	}
	return nil
}

type deadlineReadCloser struct {
	io.ReadCloser
	timeout     time.Duration
	setDeadline func(time.Time) error
}
type deadlineWriter struct {
	io.Writer
	timeout     time.Duration
	setDeadline func(time.Time) error
}

func (r *deadlineReadCloser) Read(p []byte) (int, error) {
	if err := setConnDeadline(r.setDeadline, r.timeout); err != nil {
		return 0, err
	}
	return r.ReadCloser.Read(p)
}
func (w *deadlineWriter) Write(p []byte) (int, error) {
	if err := setConnDeadline(w.setDeadline, w.timeout); err != nil {
		return 0, err
	}
	return w.Writer.Write(p)
}

func sameOriginRequest(r *http.Request) bool {
	if strings.EqualFold(r.Header.Get("Sec-Fetch-Site"), "cross-site") {
		return false
	}
	hosts := []string{r.Host}
	if fh := strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Host"), ",")[0]); fh != "" {
		hosts = append(hosts, fh)
	}
	check := func(raw string) bool {
		if raw == "" {
			return true
		}
		u, err := url.Parse(raw)
		if err != nil {
			return false
		}
		for _, host := range hosts {
			if strings.EqualFold(u.Host, host) {
				return true
			}
		}
		return false
	}
	return check(r.Header.Get("Origin")) && check(r.Header.Get("Referer"))
}

func validCSRF(r *http.Request, expected string) bool {
	if expected == "" || !sameOriginRequest(r) {
		return false
	}
	c, err := r.Cookie("sgc")
	h := r.Header.Get("X-CSRF-Token")
	if err != nil || c.Value == "" || h == "" || len(c.Value) != len(expected) || len(h) != len(expected) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(c.Value), []byte(expected)) == 1 && subtle.ConstantTimeCompare([]byte(h), []byte(expected)) == 1
}

func (a *Admin) auth(next http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if c, err := r.Cookie("sgs"); err == nil {
			a.mu.Lock()
			sess, ok := a.sessions[c.Value]
			now := time.Now()
			if ok && now.Before(sess.exp) {
				if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions && !validCSRF(r, sess.csrf) {
					a.mu.Unlock()
					jsonErr(w, http.StatusForbidden, "CSRF 校验失败")
					return
				}
				sess.exp = now.Add(sessionTTL)
				a.sessions[c.Value] = sess
				a.mu.Unlock()
				next(w, r)
				return
			}
			delete(a.sessions, c.Value)
			a.mu.Unlock()
		}
		jsonErr(w, http.StatusUnauthorized, "未登录或会话已过期")
	})
}

func (a *Admin) keyOrAuth(scope string, next http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if authz := r.Header.Get("Authorization"); authz != "" {
			if k, ok := strings.CutPrefix(authz, "Bearer "); ok {
				if _, valid := a.store.AuthenticateAPIKey(strings.TrimSpace(k), scope); valid {
					next(w, r)
					return
				}
			}
			jsonErr(w, http.StatusUnauthorized, "API Key 无效或缺少所需作用域")
			return
		}
		a.auth(next).ServeHTTP(w, r)
	})
}

func (a *Admin) ui(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(adminHTML)
}
func (a *Admin) meta(w http.ResponseWriter, _ *http.Request) {
	jsonOK(w, map[string]string{"title": a.store.Config().PanelTitle})
}

func (a *Admin) loginKey(r *http.Request) string {
	if ip := clientIP(r, a.store.Rules()); ip.IsValid() {
		return ip.String()
	}
	return r.RemoteAddr
}

func (a *Admin) loginBlocked(key string) time.Duration {
	now := time.Now()
	a.loginMu.Lock()
	defer a.loginMu.Unlock()
	at := a.loginAttempts[key]
	if at == nil {
		return 0
	}
	if !at.blockedUntil.IsZero() {
		if now.Before(at.blockedUntil) {
			return time.Until(at.blockedUntil)
		}
		delete(a.loginAttempts, key)
		return 0
	}
	if now.Sub(at.windowStart) > loginFailWindow {
		delete(a.loginAttempts, key)
	}
	return 0
}

func (a *Admin) recordLoginFailure(key string) time.Duration {
	now := time.Now()
	a.loginMu.Lock()
	defer a.loginMu.Unlock()
	if len(a.loginAttempts) > 2048 {
		for k, v := range a.loginAttempts {
			if now.After(v.blockedUntil) && now.Sub(v.windowStart) > loginFailWindow {
				delete(a.loginAttempts, k)
			}
		}
	}
	at := a.loginAttempts[key]
	if at == nil || now.Sub(at.windowStart) > loginFailWindow {
		at = &loginAttempt{windowStart: now}
		a.loginAttempts[key] = at
	}
	at.failures++
	if at.failures >= loginMaxFailures {
		at.blockedUntil = now.Add(loginBlockDuration)
		at.failures = 0
		return loginBlockDuration
	}
	return 0
}

func (a *Admin) resetLoginFailures(key string) {
	a.loginMu.Lock()
	delete(a.loginAttempts, key)
	a.loginMu.Unlock()
}

func (a *Admin) sessionCookie(w http.ResponseWriter, name, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: a.prefix + "/", MaxAge: maxAge, HttpOnly: name == "sgs", Secure: a.store.Config().SecureCookies, SameSite: http.SameSiteStrictMode})
}
func (a *Admin) setSessionCookies(w http.ResponseWriter, sessionToken, csrf string) {
	age := int(sessionTTL.Seconds())
	a.sessionCookie(w, "sgs", sessionToken, age)
	a.sessionCookie(w, "sgc", csrf, age)
}
func (a *Admin) clearSessionCookies(w http.ResponseWriter) {
	a.sessionCookie(w, "sgs", "", -1)
	a.sessionCookie(w, "sgc", "", -1)
}

func (a *Admin) login(w http.ResponseWriter, r *http.Request) {
	var in struct {
		User string `json:"user"`
		Pass string `json:"pass"`
	}
	if !decode(w, r, &in) {
		return
	}
	key := a.loginKey(r)
	if wait := a.loginBlocked(key); wait > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
		jsonErr(w, http.StatusTooManyRequests, "登录失败次数过多，请稍后再试")
		return
	}
	select {
	case a.bcryptSem <- struct{}{}:
	case <-r.Context().Done():
		return
	}
	ok := a.store.CheckLogin(in.User, in.Pass)
	<-a.bcryptSem
	if !ok {
		blocked := a.recordLoginFailure(key)
		time.Sleep(600 * time.Millisecond)
		if blocked > 0 {
			w.Header().Set("Retry-After", strconv.Itoa(int(blocked.Seconds())))
			jsonErr(w, http.StatusTooManyRequests, "登录失败次数过多，请稍后再试")
			return
		}
		jsonErr(w, http.StatusUnauthorized, "用户名或密码错误")
		return
	}
	a.resetLoginFailures(key)
	tok, csrf, now := randHex(16), randHex(16), time.Now()
	a.mu.Lock()
	for k, sess := range a.sessions {
		if now.After(sess.exp) {
			delete(a.sessions, k)
		}
	}
	a.sessions[tok] = adminSession{exp: now.Add(sessionTTL), csrf: csrf}
	a.mu.Unlock()
	a.setSessionCookies(w, tok, csrf)
	jsonOK(w, map[string]bool{"ok": true})
}

func (a *Admin) logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie("sgs"); err == nil {
		a.mu.Lock()
		delete(a.sessions, c.Value)
		a.mu.Unlock()
	}
	a.clearSessionCookies(w)
	jsonOK(w, map[string]bool{"ok": true})
}

func (a *Admin) logsGet(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit := 0
	fmt.Sscanf(q.Get("limit"), "%d", &limit)
	offset, err := queryInt(r, "cursor", 0, 0, 0)
	if err != nil {
		jsonErr(w, http.StatusBadRequest, "cursor 无效")
		return
	}
	entries, total, hasMore := a.logger.QueryPage(QueryOpts{Range: q.Get("range"), IP: strings.TrimSpace(q.Get("ip")), Status: strings.TrimSpace(q.Get("status")), Token: strings.TrimSpace(q.Get("token")), UA: strings.TrimSpace(q.Get("ua")), SubOnly: q.Get("subonly") == "1", BlockOnly: q.Get("block") == "1", SubPrefix: a.store.Config().SubPath, Limit: limit, Offset: offset})
	for i := range entries {
		entries[i].City = a.geo.LookupIP(entries[i].IP)
	}
	var next any
	if hasMore {
		next = strconv.Itoa(offset + len(entries))
	}
	jsonOK(w, map[string]any{"entries": entries, "total": total, "next_cursor": next})
}

func (a *Admin) logsExport(w http.ResponseWriter, r *http.Request) {
	rng := r.URL.Query().Get("range")
	if rng != "all" {
		rng = "today"
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="logs-%s-%s.jsonl"`, rng, time.Now().Format("20060102-150405")))
	rc := http.NewResponseController(w)
	_ = setConnDeadline(rc.SetWriteDeadline, logTransferIdleTimeout)
	out := &deadlineWriter{Writer: w, timeout: logTransferIdleTimeout, setDeadline: rc.SetWriteDeadline}
	for _, p := range a.logger.files(rng) {
		if f, err := os.Open(p); err == nil {
			_, _ = io.Copy(out, f)
			f.Close()
		}
	}
}

func (a *Admin) logsImport(w http.ResponseWriter, r *http.Request) {
	rc := http.NewResponseController(w)
	body := &deadlineReadCloser{ReadCloser: r.Body, timeout: logTransferIdleTimeout, setDeadline: rc.SetReadDeadline}
	b, err := io.ReadAll(http.MaxBytesReader(w, body, 64<<20))
	_ = setConnDeadline(rc.SetWriteDeadline, logTransferIdleTimeout)
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			jsonErr(w, http.StatusRequestEntityTooLarge, "日志文件超过 64MB 导入上限")
		} else {
			jsonErr(w, http.StatusBadRequest, "读取失败: "+err.Error())
		}
		return
	}
	added, err := a.logger.Import(string(b))
	if err != nil {
		jsonErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	jsonOK(w, map[string]int{"added": added})
}

func (a *Admin) logsCleanup(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Days int `json:"days"`
	}
	if !decode(w, r, &in) {
		return
	}
	n, err := a.logger.Cleanup(in.Days)
	if err != nil {
		jsonErr(w, http.StatusBadRequest, err.Error())
		return
	}
	jsonOK(w, map[string]int{"removed": n})
}

func tokenSet(es []Entry) map[string]bool {
	out := map[string]bool{}
	for _, e := range es {
		out[e.Value] = true
	}
	return out
}
func (a *Admin) analysis(w http.ResponseWriter, _ *http.Request) {
	cfg := a.store.Config()
	jsonOK(w, a.logger.AnalyzeToday(tokenSet(cfg.TokenBlacklist), cfg.SuspTokenIPs, cfg.SuspIPTokens))
}

func queryInt(r *http.Request, key string, def, min, max int) (int, error) {
	raw := r.URL.Query().Get(key)
	if raw == "" {
		return def, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < min || (max > 0 && n > max) {
		return 0, fmt.Errorf("%s 无效", key)
	}
	return n, nil
}

func (a *Admin) risky(w http.ResponseWriter, r *http.Request) {
	cfg := a.store.Config()
	toks := a.logger.RiskyTokens(a.geo.LookupCNIP, RiskRules{Window: time.Duration(cfg.RiskWindowMin) * time.Minute, MinCities: cfg.RiskCityChanges, MinProvinces: cfg.RiskProvinceChanges, MinCityReqs: cfg.RiskCityMinReqs, MinCitySpan: time.Duration(cfg.RiskCityMinSpanMin) * time.Minute, SubPath: cfg.SubPath}, tokenSet(cfg.TokenBlacklist))
	if toks == nil {
		toks = []RiskyToken{}
	}
	limit, err := queryInt(r, "limit", 200, 1, 1000)
	if err != nil {
		jsonErr(w, http.StatusBadRequest, "limit 须在 1-1000 之间")
		return
	}
	offset, err := queryInt(r, "cursor", 0, 0, 0)
	if err != nil {
		jsonErr(w, http.StatusBadRequest, "cursor 无效")
		return
	}
	total := len(toks)
	if offset > total {
		offset = total
	}
	end := min(offset+limit, total)
	page := toks[offset:end]
	if page == nil {
		page = []RiskyToken{}
	}
	var next any
	if end < total {
		next = strconv.Itoa(end)
	}
	jsonOK(w, map[string]any{"window_min": cfg.RiskWindowMin, "min_cities": cfg.RiskCityChanges, "min_provinces": cfg.RiskProvinceChanges, "min_city_reqs": cfg.RiskCityMinReqs, "min_city_span_min": cfg.RiskCityMinSpanMin, "geo_loaded": a.geo.Loaded(), "risk_geo_ready": a.geo.RiskReady(), "geo_version": a.geo.Version(), "generated_at": time.Now(), "tokens": page, "total": total, "limit": limit, "next_cursor": next})
}

func (a *Admin) riskyAck(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Tokens []string `json:"tokens"`
	}
	if !decode(w, r, &in) || len(in.Tokens) == 0 || len(in.Tokens) > 1000 {
		jsonErr(w, http.StatusBadRequest, "参数错误：需 1-1000 个 {\"tokens\":[\"...\"]}")
		return
	}
	for i := range in.Tokens {
		in.Tokens[i] = strings.TrimSpace(in.Tokens[i])
		if len(in.Tokens[i]) > 512 {
			jsonErr(w, http.StatusBadRequest, "单个 Token 不能超过 512 字节")
			return
		}
	}
	acked := 0
	err := a.store.Update(func(c *Config) error {
		have := tokenSet(c.TokenBlacklist)
		for _, t := range in.Tokens {
			if t != "" && !have[t] {
				have[t] = true
				c.TokenBlacklist = append(c.TokenBlacklist, Entry{Value: t, Remark: "风险已处理 " + time.Now().Format("2006-01-02")})
				acked++
			}
		}
		return nil
	})
	if err != nil {
		jsonErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	jsonOK(w, map[string]int{"acked": acked})
}

type listItem struct {
	Value  string `json:"value"`
	Remark string `json:"remark,omitempty"`
	Cloud  string `json:"cloud,omitempty"`
	Stats  []KV   `json:"stats,omitempty"`
}

func listItems(es []Entry, cloud *CloudIPs) []listItem {
	out := make([]listItem, 0, len(es))
	for _, e := range es {
		it := listItem{Value: e.Value, Remark: e.Remark}
		if cloud != nil {
			if p, err := parsePrefixLoose(e.Value); err == nil {
				it.Cloud = cloud.Match(p.Addr())
			}
		}
		out = append(out, it)
	}
	return out
}

func (a *Admin) listsGet(w http.ResponseWriter, _ *http.Request) {
	cfg := a.store.Config()
	vals := make([]string, len(cfg.TokenBlacklist))
	for i, e := range cfg.TokenBlacklist {
		vals[i] = e.Value
	}
	stats := a.logger.TokenStats(vals)
	tokens := make([]listItem, 0, len(vals))
	for i, v := range vals {
		tokens = append(tokens, listItem{Value: v, Remark: cfg.TokenBlacklist[i].Remark, Stats: stats[v]})
	}
	jsonOK(w, map[string]any{"ip_whitelist": listItems(cfg.IPWhitelist, nil), "ip_blacklist": listItems(cfg.IPBlacklist, a.cloud), "ua_ban": listItems(cfg.UABan, nil), "ua_allow": listItems(cfg.UAAllow, nil), "token_blacklist": tokens})
}

func validListValue(list, value string) error {
	if value == "" {
		return fmt.Errorf("值不能为空")
	}
	if list == "ip_whitelist" || list == "ip_blacklist" {
		if _, err := parsePrefixLoose(value); err != nil {
			return fmt.Errorf("无效 IP/CIDR: %v", err)
		}
	}
	return nil
}

func (a *Admin) listsAdd(w http.ResponseWriter, r *http.Request) {
	var in struct{ List, Value, Remark string }
	if !decode(w, r, &in) {
		return
	}
	in.Value = strings.TrimSpace(in.Value)
	if err := validListValue(in.List, in.Value); err != nil {
		jsonErr(w, http.StatusBadRequest, err.Error())
		return
	}
	err := a.store.Update(func(c *Config) error {
		l := c.list(in.List)
		if l == nil {
			return fmt.Errorf("未知列表")
		}
		for i := range *l {
			if (*l)[i].Value == in.Value {
				(*l)[i].Remark = in.Remark
				return nil
			}
		}
		*l = append(*l, Entry{Value: in.Value, Remark: in.Remark})
		return nil
	})
	if err != nil {
		jsonErr(w, http.StatusBadRequest, err.Error())
		return
	}
	jsonOK(w, map[string]bool{"ok": true})
}

func (a *Admin) listsDel(w http.ResponseWriter, r *http.Request) {
	var in struct{ List, Value string }
	if !decode(w, r, &in) {
		return
	}
	err := a.store.Update(func(c *Config) error {
		l := c.list(in.List)
		if l == nil {
			return fmt.Errorf("未知列表")
		}
		out := (*l)[:0]
		for _, e := range *l {
			if e.Value != in.Value {
				out = append(out, e)
			}
		}
		*l = out
		return nil
	})
	if err != nil {
		jsonErr(w, http.StatusBadRequest, err.Error())
		return
	}
	jsonOK(w, map[string]bool{"ok": true})
}

func (a *Admin) listsImport(w http.ResponseWriter, r *http.Request) {
	var in struct{ List, Text string }
	if !decode(w, r, &in) {
		return
	}
	if in.List != "ip_whitelist" && in.List != "ip_blacklist" {
		jsonErr(w, http.StatusBadRequest, "该列表不支持批量导入")
		return
	}
	added, skipped := 0, 0
	err := a.store.Update(func(c *Config) error {
		l := c.list(in.List)
		have := tokenSet(*l)
		for _, line := range strings.Split(in.Text, "\n") {
			fields := strings.Fields(strings.TrimSpace(strings.ReplaceAll(line, ",", " ")))
			if len(fields) == 0 || strings.HasPrefix(fields[0], "#") {
				continue
			}
			value := fields[0]
			if _, err := parsePrefixLoose(value); err != nil || have[value] {
				skipped++
				continue
			}
			have[value] = true
			*l = append(*l, Entry{Value: value, Remark: strings.Join(fields[1:], " ")})
			added++
		}
		return nil
	})
	if err != nil {
		jsonErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	jsonOK(w, map[string]int{"added": added, "skipped": skipped})
}

func (a *Admin) listsExport(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("list")
	cfg := a.store.Config()
	l := cfg.list(name)
	if l == nil {
		jsonErr(w, http.StatusBadRequest, "未知列表")
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s.txt"`, name))
	for _, e := range *l {
		if e.Remark != "" {
			fmt.Fprintf(w, "%s,%s\n", e.Value, e.Remark)
		} else {
			fmt.Fprintln(w, e.Value)
		}
	}
}

func (a *Admin) settingsGet(w http.ResponseWriter, _ *http.Request) {
	cfg := a.store.Config()
	user, panel := a.store.SecretsInfo()
	jsonOK(w, struct {
		Revision uint64 `json:"revision"`
		Config
		User      string           `json:"user"`
		PanelPath string           `json:"panel_path"`
		APIKeys   []APIKeyMetadata `json:"api_keys"`
	}{cfg.Revision, cfg, user, panel, a.store.APIKeyMetadata()})
}

func mergeConfig(base Config, patch map[string]json.RawMessage) (Config, error) {
	raw, err := json.Marshal(base)
	if err != nil {
		return Config{}, err
	}
	merged := map[string]json.RawMessage{}
	if err := json.Unmarshal(raw, &merged); err != nil {
		return Config{}, err
	}
	for key, value := range patch {
		if key != "revision" && string(value) != "null" {
			merged[key] = value
		}
	}
	raw, err = json.Marshal(merged)
	if err != nil {
		return Config{}, err
	}
	var out Config
	if err := json.Unmarshal(raw, &out); err != nil {
		return Config{}, err
	}
	trimString := func(key string, target *string) {
		if value, ok := patch[key]; ok && string(value) != "null" {
			*target = strings.TrimSpace(*target)
		}
	}
	trimString("upstream", &out.Upstream)
	trimString("sub_path", &out.SubPath)
	trimString("gateway_addr", &out.GatewayAddr)
	trimString("admin_addr", &out.AdminAddr)
	trimString("panel_title", &out.PanelTitle)
	trimString("real_ip_header", &out.RealIPHeader)
	trimString("geo_cn_url", &out.GeoCNURL)
	trimString("geo_cn_sha256", &out.GeoCNHash)
	trimString("geo_db_url", &out.GeoDBURL)
	trimString("geo_db_sha256", &out.GeoDBHash)
	trimString("cert_domain", &out.CertDomain)
	trimString("asn_url_template", &out.ASNURLTemplate)
	if raw, ok := patch["trusted_proxies"]; ok && string(raw) != "null" && len(out.TrustedProxies) == 0 {
		out.TrustedProxies = nil
	}
	_, hasCNHash := patch["geo_cn_sha256"]
	_, hasDBHash := patch["geo_db_sha256"]
	if raw, ok := patch["geo_cn_url"]; ok && string(raw) != "null" && (!hasCNHash || string(patch["geo_cn_sha256"]) == "null") && out.GeoCNURL != base.GeoCNURL {
		out.GeoCNHash = ""
	}
	if raw, ok := patch["geo_db_url"]; ok && string(raw) != "null" && (!hasDBHash || string(patch["geo_db_sha256"]) == "null") && out.GeoDBURL != base.GeoDBURL {
		out.GeoDBHash = ""
	}
	return out, nil
}

func (a *Admin) settingsPost(w http.ResponseWriter, r *http.Request) {
	var patch map[string]json.RawMessage
	if err := readJSON(w, r, &patch); err != nil {
		jsonErr(w, http.StatusBadRequest, "参数错误: "+err.Error())
		return
	}
	var expected *uint64
	if raw, ok := patch["revision"]; ok && string(raw) != "null" {
		var rev uint64
		if err := json.Unmarshal(raw, &rev); err != nil {
			jsonErr(w, http.StatusBadRequest, "参数错误: "+err.Error())
			return
		}
		expected = &rev
	}
	old := a.store.Config()
	candidate, err := mergeConfig(old, patch)
	if err != nil {
		jsonErr(w, http.StatusBadRequest, "参数错误: "+err.Error())
		return
	}
	if err := validateConfig(&candidate); err != nil {
		jsonErr(w, http.StatusBadRequest, err.Error())
		return
	}
	applyDefaults(&candidate)
	if err := validateConfig(&candidate); err != nil {
		jsonErr(w, http.StatusBadRequest, err.Error())
		return
	}
	err = a.store.UpdateExpected(expected, func(c *Config) error {
		merged, err := mergeConfig(*c, patch)
		if err != nil {
			return err
		}
		*c = merged
		return nil
	})
	if errors.Is(err, ErrRevisionConflict) {
		jsonErr(w, http.StatusConflict, err.Error())
		return
	}
	if err != nil {
		jsonErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	next := a.store.Config()
	a.logger.SetLimits(next.LogMaxMBPerDay, next.LogMaxTotalMB)
	jsonOK(w, map[string]any{"ok": true, "restart_needed": old.GatewayAddr != next.GatewayAddr || old.AdminAddr != next.AdminAddr, "revision": next.Revision})
}

func (a *Admin) apiKeyCreate(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name   string   `json:"name"`
		Scopes []string `json:"scopes"`
	}
	if err := readJSON(w, r, &in); err != nil {
		jsonErr(w, http.StatusBadRequest, "参数错误: "+err.Error())
		return
	}
	if len(in.Scopes) == 0 {
		in.Scopes = []string{ScopeRiskyRead, ScopeRiskyAck}
	}
	key, rec, err := a.store.CreateAPIKey(in.Name, in.Scopes)
	if err != nil {
		jsonErr(w, http.StatusBadRequest, err.Error())
		return
	}
	jsonOK(w, map[string]any{"key": key, "record": rec, "api_keys": a.store.APIKeyMetadata()})
}

func (a *Admin) apiKeyRevoke(w http.ResponseWriter, r *http.Request) {
	var in struct {
		ID string `json:"id"`
	}
	if !decode(w, r, &in) || strings.TrimSpace(in.ID) == "" {
		jsonErr(w, http.StatusBadRequest, "参数错误")
		return
	}
	removed, err := a.store.RevokeAPIKey(strings.TrimSpace(in.ID))
	if err != nil {
		jsonErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	jsonOK(w, map[string]any{"removed": removed, "api_keys": a.store.APIKeyMetadata()})
}

func (a *Admin) apiKeyRotate(w http.ResponseWriter, r *http.Request) {
	var discard struct{}
	if err := readJSON(w, r, &discard); err != nil {
		jsonErr(w, http.StatusBadRequest, "参数错误: "+err.Error())
		return
	}
	key, rec, err := a.store.RotateDefaultAPIKey()
	if err != nil {
		jsonErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	jsonOK(w, map[string]any{"key": key, "record": rec, "api_keys": a.store.APIKeyMetadata()})
}

func (a *Admin) health(w http.ResponseWriter, _ *http.Request) {
	cfg := a.store.Config()
	jsonOK(w, map[string]any{"config_revision": cfg.Revision, "logger": a.logger.Stats(), "geo": map[string]any{"loaded": a.geo.Loaded(), "risk_ready": a.geo.RiskReady(), "version": a.geo.Version(), "dbs": a.geo.Status()}, "cloud": map[string]any{"providers": a.cloud.Status(), "refresh_running": a.cloud.RefreshRunning(), "load_error": a.cloud.LoadError(), "save_error": a.cloud.SaveError()}})
}

func (a *Admin) passwordPost(w http.ResponseWriter, r *http.Request) {
	var in struct{ User, Pass string }
	if !decode(w, r, &in) || strings.TrimSpace(in.User) == "" {
		jsonErr(w, http.StatusBadRequest, "参数错误")
		return
	}
	if len(in.Pass) < 8 {
		jsonErr(w, http.StatusBadRequest, "密码至少8位")
		return
	}
	if len([]byte(in.Pass)) > 72 {
		jsonErr(w, http.StatusBadRequest, "密码不能超过72字节")
		return
	}
	if err := a.store.SetCredentials(strings.TrimSpace(in.User), in.Pass); err != nil {
		jsonErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	a.mu.Lock()
	a.sessions = map[string]adminSession{}
	a.mu.Unlock()
	a.clearSessionCookies(w)
	jsonOK(w, map[string]bool{"ok": true})
}

func (a *Admin) cloudGet(w http.ResponseWriter, _ *http.Request) {
	jsonOK(w, map[string]any{"providers": a.cloud.Status(), "running": a.cloud.RefreshRunning(), "load_error": a.cloud.LoadError(), "save_error": a.cloud.SaveError()})
}
func (a *Admin) cloudRefresh(w http.ResponseWriter, _ *http.Request) {
	started := a.cloud.StartRefresh(a.store.Config().ASNURLTemplate)
	jsonOK(w, map[string]any{"started": started, "running": a.cloud.RefreshRunning(), "providers": a.cloud.Status()})
}
func (a *Admin) geoGet(w http.ResponseWriter, _ *http.Request) {
	jsonOK(w, map[string]any{"dbs": a.geo.Status(), "running": a.geo.RefreshRunning(), "risk_ready": a.geo.RiskReady()})
}
func (a *Admin) geoRefresh(w http.ResponseWriter, _ *http.Request) {
	cfg := a.store.Config()
	started := a.geo.StartRefresh(cfg.GeoCNURL, cfg.GeoDBURL, cfg.GeoCNHash, cfg.GeoDBHash)
	jsonOK(w, map[string]any{"started": started, "running": a.geo.RefreshRunning(), "dbs": a.geo.Status(), "risk_ready": a.geo.RiskReady()})
}

func (a *Admin) certInfo(w http.ResponseWriter, _ *http.Request) {
	domain := a.store.Config().CertDomain
	if domain == "" {
		jsonOK(w, map[string]string{"error": "未配置证书监控域名（设置页填写对外域名）"})
		return
	}
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", domain+":443", &tls.Config{ServerName: domain, MinVersion: tls.VersionTLS12})
	if err != nil {
		jsonOK(w, map[string]string{"error": err.Error()})
		return
	}
	defer conn.Close()
	cert := conn.ConnectionState().PeerCertificates[0]
	jsonOK(w, map[string]any{"domain": domain, "issuer": cert.Issuer.CommonName, "not_after": cert.NotAfter, "days_left": int(time.Until(cert.NotAfter).Hours() / 24)})
}

package main

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/bcrypt"
)

const (
	ScopeRiskyRead = "risky:read"
	ScopeRiskyAck  = "risky:ack"
)

var ErrRevisionConflict = errors.New("配置已被其他请求修改，请刷新后重试")

// Entry 名单条目：IP/CIDR、UA关键词或 Token。
type Entry struct {
	Value  string `json:"value"`
	Remark string `json:"remark,omitempty"`
}

// Config 运行期可变配置（后台可改、立即热生效；监听地址类改动需重启）
type Config struct {
	Revision            uint64   `json:"revision,omitempty"` // 乐观并发版本，每次成功修改递增
	Upstream            string   `json:"upstream"`
	SubPath             string   `json:"sub_path"`
	GatewayAddr         string   `json:"gateway_addr"`
	AdminAddr           string   `json:"admin_addr"`
	PanelTitle          string   `json:"panel_title"`
	RealIPHeader        string   `json:"real_ip_header"`
	TrustedProxies      []string `json:"trusted_proxies"`
	RatePerMin          float64  `json:"rate_per_min"`
	RateBurst           int      `json:"rate_burst"`
	SuspTokenIPs        int      `json:"susp_token_ips"`
	SuspIPTokens        int      `json:"susp_ip_tokens"`
	GeoCNURL            string   `json:"geo_cn_url"`              // GeoCN 中国城市库下载地址（mmdb）
	GeoCNHash           string   `json:"geo_cn_sha256,omitempty"` // 可选 SHA-256；空=不校验摘要
	GeoDBURL            string   `json:"geo_db_url"`              // GeoIP 城市库下载地址（mmdb）
	GeoDBHash           string   `json:"geo_db_sha256,omitempty"` // 可选 SHA-256
	RiskWindowMin       int      `json:"risk_window_min"`         // 风险检测时间窗（分钟）
	RiskCityChanges     int      `json:"risk_city_changes"`       // 有效城市数阈值（键名保留旧名）
	RiskProvinceChanges int      `json:"risk_province_changes"`   // 有效省份数阈值
	RiskCityMinReqs     int      `json:"risk_city_min_reqs"`      // 每城最少请求数
	RiskCityMinSpanMin  int      `json:"risk_city_min_span_min"`  // 每城首末次请求最短跨度（分钟）
	LogRetainDays       int      `json:"log_retain_days"`         // 日志保留天数，过期整天文件自动删除
	LogMaxMBPerDay      int64    `json:"log_max_mb_per_day"`      // 单日日志上限（MB）
	LogMaxTotalMB       int64    `json:"log_max_total_mb"`        // 日志目录总上限（MB）
	SecureCookies       bool     `json:"secure_cookies"`          // HTTPS 隧道下为管理 Cookie 加 Secure
	CertDomain          string   `json:"cert_domain"`
	ASNURLTemplate      string   `json:"asn_url_template"`
	IPWhitelist         []Entry  `json:"ip_whitelist"`
	IPBlacklist         []Entry  `json:"ip_blacklist"`
	UABan               []Entry  `json:"ua_ban"`
	UAAllow             []Entry  `json:"ua_allow"`
	TokenBlacklist      []Entry  `json:"token_blacklist"` // 语义：仅从统计中排除+监控，不拦截请求
}

func (c *Config) list(name string) *[]Entry {
	switch name {
	case "ip_whitelist":
		return &c.IPWhitelist
	case "ip_blacklist":
		return &c.IPBlacklist
	case "ua_ban":
		return &c.UABan
	case "ua_allow":
		return &c.UAAllow
	case "token_blacklist":
		return &c.TokenBlacklist
	}
	return nil
}

// APIKeyRecord 只保存 API Key 的 SHA-256 指纹，明文仅在创建/轮换时返回一次。
type APIKeyRecord struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	Hash       string     `json:"hash"`
	Scopes     []string   `json:"scopes"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
}

// APIKeyMetadata 是返回给管理界面的安全元数据。
type APIKeyMetadata struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	Scopes     []string   `json:"scopes"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
}

// Secrets 部署期一次性机密（升级/重启不得覆盖）
type Secrets struct {
	User      string         `json:"user"`
	PassHash  string         `json:"pass_hash"`
	PanelPath string         `json:"panel_path"`
	APIKey    string         `json:"api_key,omitempty"` // 旧版本明文键，启动时迁移为哈希后清空
	APIKeys   []APIKeyRecord `json:"api_keys,omitempty"`
}

// Rules 网关热路径使用的已编译规则快照（atomic 替换实现热加载）
type Rules struct {
	upstream        *url.URL
	subPath, header string
	trusted         []netip.Prefix
	white, black    []netip.Prefix
	uaAllow, uaBan  []string
	ratePerMin      float64
	rateBurst       int
}

type Store struct {
	dir        string
	mu         sync.Mutex
	cfg        Config
	sec        Secrets
	rules      atomic.Pointer[Rules]
	lastKeyLog atomic.Int64
}

func randHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(fmt.Sprintf("crypto/rand 失败: %v", err))
	}
	return hex.EncodeToString(b)
}

func hashAPIKey(key string) string {
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:])
}

func defaultConfig() Config {
	return Config{SubPath: "/api/v1/client/subscribe", GatewayAddr: ":18080", AdminAddr: "127.0.0.1:18081", PanelTitle: "SubGate", RealIPHeader: "CF-Connecting-IP", TrustedProxies: []string{"127.0.0.0/8", "::1/128"}, RatePerMin: 20, RateBurst: 5, SuspTokenIPs: 3, SuspIPTokens: 3, GeoCNURL: defaultGeoCNURL, GeoCNHash: defaultGeoCNHash, GeoDBURL: defaultGeoDBURL, GeoDBHash: defaultGeoDBHash, RiskWindowMin: 1440, RiskCityChanges: 5, RiskProvinceChanges: 3, RiskCityMinReqs: 2, RiskCityMinSpanMin: 10, LogRetainDays: 5, LogMaxMBPerDay: 256, LogMaxTotalMB: 1024, ASNURLTemplate: defaultASNTemplate}
}

func applyDefaults(c *Config) {
	d := defaultConfig()
	cnHashEmpty, dbHashEmpty := c.GeoCNHash == "", c.GeoDBHash == ""
	cnCustom := c.GeoCNURL != "" && c.GeoCNURL != legacyDefaultGeoCNURL && c.GeoCNURL != d.GeoCNURL
	dbCustom := c.GeoDBURL != "" && c.GeoDBURL != legacyDefaultGeoDBURL && c.GeoDBURL != d.GeoDBURL
	rv, dv := reflect.ValueOf(c).Elem(), reflect.ValueOf(d)
	for i := 0; i < rv.NumField(); i++ {
		f := rv.Field(i)
		switch f.Kind() {
		case reflect.String:
			if f.Len() == 0 {
				f.SetString(dv.Field(i).String())
			}
		case reflect.Int, reflect.Int64:
			if f.Int() < 1 {
				f.SetInt(dv.Field(i).Int())
			}
		case reflect.Float64:
			if f.Float() <= 0 {
				f.SetFloat(dv.Field(i).Float())
			}
		}
	}
	c.SubPath = normalizeSubPath(c.SubPath)
	if c.GeoCNURL == legacyDefaultGeoCNURL {
		c.GeoCNURL = d.GeoCNURL
	}
	if c.GeoDBURL == legacyDefaultGeoDBURL {
		c.GeoDBURL = d.GeoDBURL
	}
	if cnCustom && cnHashEmpty || c.GeoCNURL == legacyDefaultGeoCNURL && cnHashEmpty {
		c.GeoCNHash = ""
	}
	if dbCustom && dbHashEmpty || c.GeoDBURL == legacyDefaultGeoDBURL && dbHashEmpty {
		c.GeoDBHash = ""
	}
	if c.ASNURLTemplate == legacyDefaultASNTemplate {
		c.ASNURLTemplate = d.ASNURLTemplate
	}
	if c.LogMaxTotalMB < c.LogMaxMBPerDay {
		c.LogMaxTotalMB = d.LogMaxTotalMB
	}
}

func atomicWriteFile(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	if err = f.Chmod(perm); err == nil {
		_, err = f.Write(data)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

func writeJSONFile(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return atomicWriteFile(path, append(b, '\n'), 0o600)
}

// writeSecrets 写入部署期机密；pass/panel 为空则随机生成。返回的 API Key 明文仅供调用方展示一次。
func writeSecrets(dir, user, pass, panel string) (Secrets, string, error) {
	if user == "" {
		user = "admin"
	}
	if pass == "" {
		pass = randHex(12)
		fmt.Printf("生成管理员密码: %s\n", pass)
	}
	if panel == "" {
		panel = randHex(8)
	}
	h, err := bcrypt.GenerateFromPassword([]byte(pass), bcrypt.DefaultCost)
	if err != nil {
		return Secrets{}, "", err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return Secrets{}, "", err
	}
	key, rec, _ := newAPIKey("default", []string{ScopeRiskyRead, ScopeRiskyAck})
	sec := Secrets{User: user, PassHash: string(h), PanelPath: panel, APIKeys: []APIKeyRecord{rec}}
	if err := writeJSONFile(filepath.Join(dir, "secrets.json"), sec); err != nil {
		return Secrets{}, "", err
	}
	return sec, key, nil
}

func cloneConfig(c Config) Config {
	c.TrustedProxies = slices.Clone(c.TrustedProxies)
	c.IPWhitelist = slices.Clone(c.IPWhitelist)
	c.IPBlacklist = slices.Clone(c.IPBlacklist)
	c.UABan = slices.Clone(c.UABan)
	c.UAAllow = slices.Clone(c.UAAllow)
	c.TokenBlacklist = slices.Clone(c.TokenBlacklist)
	return c
}

func cloneSecrets(s Secrets) Secrets {
	s.APIKeys = slices.Clone(s.APIKeys)
	for i := range s.APIKeys {
		s.APIKeys[i].Scopes = slices.Clone(s.APIKeys[i].Scopes)
		if s.APIKeys[i].LastUsedAt != nil {
			t := *s.APIKeys[i].LastUsedAt
			s.APIKeys[i].LastUsedAt = &t
		}
	}
	return s
}

func LoadStore(dir string) (*Store, error) {
	return loadStore(dir, true)
}

// LoadStoreReadOnly 加载配置与机密快照，不创建目录、不补写默认值，也不迁移或重写磁盘文件。
func LoadStoreReadOnly(dir string) (*Store, error) {
	return loadStore(dir, false)
}

func loadStore(dir string, persist bool) (*Store, error) {
	if persist {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, err
		}
	}
	s := &Store{dir: dir}

	cp := filepath.Join(dir, "config.json")
	configExists := false
	if b, err := os.ReadFile(cp); err == nil {
		configExists = true
		if err := json.Unmarshal(b, &s.cfg); err != nil {
			return nil, fmt.Errorf("config.json 解析失败: %w", err)
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	} else if !persist {
		return nil, fmt.Errorf("config.json 不存在")
	} else {
		s.cfg = defaultConfig()
	}
	beforeDefaults := cloneConfig(s.cfg)
	applyDefaults(&s.cfg)
	if err := validateConfig(&s.cfg); err != nil {
		return nil, fmt.Errorf("config.json 校验失败: %w", err)
	}
	if persist && (!configExists || !reflect.DeepEqual(beforeDefaults, s.cfg)) {
		if err := writeJSONFile(cp, s.cfg); err != nil {
			return nil, err
		}
	}

	sp := filepath.Join(dir, "secrets.json")
	secretsChanged := false
	if b, err := os.ReadFile(sp); err == nil {
		if err := json.Unmarshal(b, &s.sec); err != nil {
			return nil, fmt.Errorf("secrets.json 解析失败: %w", err)
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	} else if !persist {
		return nil, fmt.Errorf("secrets.json 不存在")
	} else {
		pass := randHex(12)
		sec, key, err := writeSecrets(dir, "admin", pass, "")
		if err != nil {
			return nil, err
		}
		s.sec = sec
		log.Printf("首次启动，已生成管理员账号 admin / %s ，后台路径 /%s/ ，默认 API Key / %s （均请立即记录；API Key 仅显示一次）", pass, sec.PanelPath, key)
	}
	if s.sec.APIKey != "" { // 旧版本明文 Key：迁移成哈希记录，原 Key 继续有效。
		hash := hashAPIKey(s.sec.APIKey)
		found := false
		for _, k := range s.sec.APIKeys {
			if subtle.ConstantTimeCompare([]byte(k.Hash), []byte(hash)) == 1 {
				found = true
				break
			}
		}
		if !found {
			s.sec.APIKeys = append(s.sec.APIKeys, APIKeyRecord{
				ID: randHex(8), Name: "legacy", Hash: hash,
				Scopes: []string{ScopeRiskyRead, ScopeRiskyAck}, CreatedAt: time.Now().UTC(),
			})
		}
		s.sec.APIKey = ""
		secretsChanged = true
	}
	for i := range s.sec.APIKeys {
		if s.sec.APIKeys[i].ID == "" {
			s.sec.APIKeys[i].ID = randHex(8)
			secretsChanged = true
		}
		if len(s.sec.APIKeys[i].Scopes) == 0 {
			s.sec.APIKeys[i].Scopes = []string{ScopeRiskyRead, ScopeRiskyAck}
			secretsChanged = true
		}
	}
	if persist && secretsChanged {
		if err := writeJSONFile(sp, s.sec); err != nil {
			return nil, err
		}
	}
	s.rules.Store(compileConfig(s.cfg))
	return s, nil
}

func parsePrefixLoose(v string) (netip.Prefix, error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return netip.Prefix{}, fmt.Errorf("空值")
	}
	if !strings.Contains(v, "/") {
		a, err := netip.ParseAddr(v)
		if err != nil {
			return netip.Prefix{}, err
		}
		a = a.Unmap()
		return netip.PrefixFrom(a, a.BitLen()), nil
	}
	p, err := netip.ParsePrefix(v)
	if err != nil {
		return netip.Prefix{}, err
	}
	return p.Masked(), nil
}

func compilePrefixes(vals []string) []netip.Prefix {
	var out []netip.Prefix
	for _, v := range vals {
		if p, err := parsePrefixLoose(v); err == nil {
			out = append(out, p)
		} else if strings.TrimSpace(v) != "" {
			log.Printf("忽略无效 IP/CIDR: %q", v)
		}
	}
	return out
}

func compileConfig(c Config) *Rules {
	r := &Rules{subPath: normalizeSubPath(c.SubPath), header: strings.TrimSpace(c.RealIPHeader), ratePerMin: c.RatePerMin, rateBurst: c.RateBurst}
	if u, err := url.Parse(strings.TrimSpace(c.Upstream)); err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != "" {
		r.upstream = u
	}
	vals := func(es []Entry) []string {
		out := make([]string, 0, len(es))
		for _, e := range es {
			out = append(out, e.Value)
		}
		return out
	}
	low := func(es []Entry) []string {
		var out []string
		for _, e := range es {
			if v := strings.ToLower(strings.TrimSpace(e.Value)); v != "" {
				out = append(out, v)
			}
		}
		return out
	}
	r.trusted = compilePrefixes(c.TrustedProxies)
	r.white = compilePrefixes(vals(c.IPWhitelist))
	r.black = compilePrefixes(vals(c.IPBlacklist))
	r.uaAllow = low(c.UAAllow)
	r.uaBan = low(c.UABan)
	return r
}

func (s *Store) compile() { s.rules.Store(compileConfig(s.cfg)) }

func (s *Store) Rules() *Rules { return s.rules.Load() }

// Update 修改配置：先写盘成功，再发布内存配置与编译规则，避免运行态/磁盘态分裂。
func (s *Store) Update(fn func(*Config) error) error {
	return s.UpdateExpected(nil, fn)
}

// UpdateExpected 支持乐观并发。expected 非 nil 且与当前 Revision 不符时返回 ErrRevisionConflict。
func (s *Store) UpdateExpected(expected *uint64, fn func(*Config) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if expected != nil && *expected != s.cfg.Revision {
		return ErrRevisionConflict
	}
	next := cloneConfig(s.cfg)
	if err := fn(&next); err != nil {
		return err
	}
	applyDefaults(&next)
	if err := validateConfig(&next); err != nil {
		return err
	}
	next.Revision = s.cfg.Revision + 1
	if err := writeJSONFile(filepath.Join(s.dir, "config.json"), next); err != nil {
		return err
	}
	s.cfg = next
	s.rules.Store(compileConfig(next))
	return nil
}

// Config 返回配置快照；各列表深拷贝，读者可安全并发使用。
func (s *Store) Config() Config {
	s.mu.Lock()
	defer s.mu.Unlock()
	return cloneConfig(s.cfg)
}

func (s *Store) SecretsInfo() (user, panelPath string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sec.User, s.sec.PanelPath
}

func keyMetadata(k APIKeyRecord) APIKeyMetadata {
	m := APIKeyMetadata{ID: k.ID, Name: k.Name, Scopes: slices.Clone(k.Scopes), CreatedAt: k.CreatedAt}
	if k.LastUsedAt != nil {
		t := *k.LastUsedAt
		m.LastUsedAt = &t
	}
	return m
}

func newAPIKey(name string, scopes []string) (string, APIKeyRecord, APIKeyMetadata) {
	key := "sg_" + randHex(8) + "_" + randHex(32)
	rec := APIKeyRecord{ID: randHex(8), Name: name, Hash: hashAPIKey(key), Scopes: slices.Clone(scopes), CreatedAt: time.Now().UTC()}
	return key, rec, keyMetadata(rec)
}

func (s *Store) APIKeyMetadata() []APIKeyMetadata {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]APIKeyMetadata, 0, len(s.sec.APIKeys))
	for _, k := range s.sec.APIKeys {
		out = append(out, keyMetadata(k))
	}
	return out
}

// CheckAPIKey 兼容旧调用：任意作用域的有效 Key 都返回 true。
func (s *Store) CheckAPIKey(k string) bool { _, ok := s.AuthenticateAPIKey(k, ""); return ok }

func (s *Store) saveSecrets(next Secrets) error {
	if err := writeJSONFile(filepath.Join(s.dir, "secrets.json"), next); err != nil {
		return err
	}
	s.sec = next
	return nil
}

// AuthenticateAPIKey 校验 Key，并可选校验作用域；成功时按分钟节流记录 last_used_at。
func (s *Store) AuthenticateAPIKey(k, scope string) (string, bool) {
	if k == "" {
		return "", false
	}
	hash := hashAPIKey(k)
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.sec.APIKeys {
		rec := &s.sec.APIKeys[i]
		if subtle.ConstantTimeCompare([]byte(rec.Hash), []byte(hash)) != 1 {
			continue
		}
		if scope != "" && !slices.Contains(rec.Scopes, scope) {
			return "", false
		}
		now := time.Now().UTC()
		if rec.LastUsedAt == nil || now.Sub(*rec.LastUsedAt) >= time.Minute {
			rec.LastUsedAt = &now
			if err := writeJSONFile(filepath.Join(s.dir, "secrets.json"), cloneSecrets(s.sec)); err != nil {
				if time.Now().Unix()-s.lastKeyLog.Load() > 60 {
					s.lastKeyLog.Store(time.Now().Unix())
					log.Printf("API Key 使用时间写盘失败: %v", err)
				}
			}
		}
		return rec.ID, true
	}
	return "", false
}

// CreateAPIKey 创建指定作用域的新 Key，明文只返回一次。
func (s *Store) CreateAPIKey(name string, scopes []string) (string, APIKeyMetadata, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		name = "default"
	}
	if len([]rune(name)) > 64 {
		return "", APIKeyMetadata{}, fmt.Errorf("Key 名称不能超过64个字符")
	}
	seen := map[string]bool{}
	clean := make([]string, 0, len(scopes))
	for _, scope := range scopes {
		if scope != ScopeRiskyRead && scope != ScopeRiskyAck {
			return "", APIKeyMetadata{}, fmt.Errorf("未知 API Key 作用域: %s", scope)
		}
		if !seen[scope] {
			seen[scope] = true
			clean = append(clean, scope)
		}
	}
	if len(clean) == 0 {
		return "", APIKeyMetadata{}, fmt.Errorf("至少需要一个 API Key 作用域")
	}
	key, rec, meta := newAPIKey(name, clean)
	s.mu.Lock()
	defer s.mu.Unlock()
	next := cloneSecrets(s.sec)
	next.APIKeys = append(next.APIKeys, rec)
	if err := s.saveSecrets(next); err != nil {
		return "", APIKeyMetadata{}, err
	}
	return key, meta, nil
}

// RevokeAPIKey 撤销指定 Key；返回是否实际删除。
func (s *Store) RevokeAPIKey(id string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := cloneSecrets(s.sec)
	kept := next.APIKeys[:0]
	for _, k := range next.APIKeys {
		if k.ID != id {
			kept = append(kept, k)
		}
	}
	if len(kept) == len(next.APIKeys) {
		return false, nil
	}
	next.APIKeys = kept
	if err := s.saveSecrets(next); err != nil {
		return false, err
	}
	return true, nil
}

// RotateDefaultAPIKey 撤销全部旧 Key 并生成拥有读写作用域的新默认 Key，明文只返回一次。
func (s *Store) RotateDefaultAPIKey() (string, APIKeyMetadata, error) {
	key, rec, meta := newAPIKey("default", []string{ScopeRiskyRead, ScopeRiskyAck})
	s.mu.Lock()
	defer s.mu.Unlock()
	next := cloneSecrets(s.sec)
	next.APIKeys, next.APIKey = []APIKeyRecord{rec}, ""
	if err := s.saveSecrets(next); err != nil {
		return "", APIKeyMetadata{}, err
	}
	return key, meta, nil
}

func (s *Store) CheckLogin(user, pass string) bool {
	s.mu.Lock()
	u, h := s.sec.User, s.sec.PassHash
	s.mu.Unlock()
	userOK := subtle.ConstantTimeCompare([]byte(u), []byte(user)) == 1
	passOK := bcrypt.CompareHashAndPassword([]byte(h), []byte(pass)) == nil
	return userOK && passOK
}

func (s *Store) SetCredentials(user, pass string) error {
	h, err := bcrypt.GenerateFromPassword([]byte(pass), bcrypt.DefaultCost)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	next := cloneSecrets(s.sec)
	next.User, next.PassHash = user, string(h)
	return s.saveSecrets(next)
}

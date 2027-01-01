package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"log"
	"net/url"
	"os"
	pathpkg "path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

type LogEntry struct {
	TS     time.Time `json:"ts"`
	IP     string    `json:"ip"`
	Method string    `json:"method"`
	Path   string    `json:"path"`   // 含查询串（含token）
	Status int       `json:"status"` // 0 = 静默断连
	Bytes  int64     `json:"bytes"`
	UA     string    `json:"ua"`
	Token  string    `json:"token,omitempty"`
	Block  string    `json:"block,omitempty"` // 拦截原因，空=放行
	City   string    `json:"city,omitempty"`  // 仅查询响应时实时填充，不落盘
}

const (
	dayFmt                = "2006-01-02"
	defaultLogMaxMBPerDay = int64(256)
	defaultLogMaxTotalMB  = int64(1024)
	maxLogPathBytes       = 4096
	maxLogUABytes         = 1024
	maxLogTokenBytes      = 512
	maxLogBlockBytes      = 128
)

func logFile(dir, day string) string { return filepath.Join(dir, "access-"+day+".jsonl") }

// Logger 按天写 JSONL 访问日志（天然滚动，清理=删文件），并对字段、单日和总目录大小设上限。
type Logger struct {
	mu            sync.Mutex
	dir           string
	day           string
	f             *os.File
	size          int64
	maxDayBytes   int64
	maxTotalBytes int64
	dropped       atomic.Uint64
	writeErrors   atomic.Uint64
	lastErr       atomic.Pointer[string]
}

type LoggerStats struct {
	Dropped     uint64 `json:"dropped"`
	WriteErrors uint64 `json:"write_errors"`
	LastError   string `json:"last_error,omitempty"`
	MaxDayMB    int64  `json:"max_day_mb"`
	MaxTotalMB  int64  `json:"max_total_mb"`
}

func truncateUTF8(s string, max int) string {
	if max <= 0 || len(s) <= max {
		return s
	}
	b := s[:max]
	for len(b) > 0 && !utf8.ValidString(b) {
		b = b[:len(b)-1]
	}
	return b
}

func sanitizeLogEntry(e *LogEntry) {
	if !e.TS.IsZero() {
		e.TS = e.TS.In(time.Local)
	}
	e.Path = truncateUTF8(e.Path, maxLogPathBytes)
	e.UA = truncateUTF8(e.UA, maxLogUABytes)
	e.Token = truncateUTF8(e.Token, maxLogTokenBytes)
	e.Block = truncateUTF8(e.Block, maxLogBlockBytes)
	e.City = "" // 城市只允许查询时实时标注，导入内容不能污染落盘日志。
}

func NewLogger(dir string) (*Logger, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return &Logger{dir: dir, maxDayBytes: defaultLogMaxMBPerDay << 20, maxTotalBytes: defaultLogMaxTotalMB << 20}, nil
}

// SetLimits 热更新日志容量（MB）；参数非法时忽略。
func (l *Logger) SetLimits(dayMB, totalMB int64) {
	if dayMB < 1 || totalMB < dayMB {
		return
	}
	l.mu.Lock()
	l.maxDayBytes, l.maxTotalBytes = dayMB<<20, totalMB<<20
	l.mu.Unlock()
}

func (l *Logger) recordWriteError(err error) {
	l.writeErrors.Add(1)
	msg := err.Error()
	l.lastErr.Store(&msg)
	if n := l.writeErrors.Load(); n == 1 || n%1000 == 0 {
		log.Printf("访问日志写入失败（累计 %d 次）: %v", n, err)
	}
}

func (l *Logger) Stats() LoggerStats {
	st := LoggerStats{Dropped: l.dropped.Load(), WriteErrors: l.writeErrors.Load()}
	if e := l.lastErr.Load(); e != nil {
		st.LastError = *e
	}
	l.mu.Lock()
	st.MaxDayMB, st.MaxTotalMB = l.maxDayBytes>>20, l.maxTotalBytes>>20
	l.mu.Unlock()
	return st
}

func (l *Logger) Write(e *LogEntry) {
	sanitizeLogEntry(e)
	b, err := json.Marshal(e)
	if err != nil {
		return
	}
	line := append(b, '\n')
	l.mu.Lock()
	defer l.mu.Unlock()
	day := e.TS.Format(dayFmt)
	if l.f == nil || day != l.day {
		if l.f != nil {
			_ = l.f.Close()
		}
		path := logFile(l.dir, day)
		f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			l.recordWriteError(err)
			return
		}
		var size int64
		if fi, err := f.Stat(); err == nil {
			size = fi.Size()
		}
		l.f, l.day, l.size = f, day, size
		l.enforceTotalLocked(path)
	}
	if l.maxDayBytes > 0 && l.size+int64(len(line)) > l.maxDayBytes {
		n := l.dropped.Add(1)
		if n == 1 || n%1000 == 0 {
			log.Printf("单日访问日志达到容量上限，已丢弃 %d 条（单日上限 %d MB）", n, l.maxDayBytes>>20)
		}
		return
	}
	n, err := l.f.Write(line)
	if err != nil || n != len(line) {
		if err == nil {
			err = fmt.Errorf("short write: %d/%d", n, len(line))
		}
		l.recordWriteError(err)
		_ = l.f.Close()
		l.f = nil
		return
	}
	l.size += int64(n)
}

func (l *Logger) Close() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f != nil {
		_ = l.f.Close()
		l.f, l.size = nil, 0
	}
}

func (l *Logger) files(rng string) []string {
	if rng != "all" {
		p := logFile(l.dir, time.Now().Format(dayFmt))
		if _, err := os.Stat(p); err == nil {
			return []string{p}
		}
		return nil
	}
	m, _ := filepath.Glob(filepath.Join(l.dir, "access-*.jsonl"))
	sort.Strings(m)
	return m
}

func forEachEntry(files []string, fn func(LogEntry)) {
	for _, p := range files {
		f, err := os.Open(p)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
		for sc.Scan() {
			var e LogEntry
			if json.Unmarshal(sc.Bytes(), &e) == nil {
				fn(e)
			}
		}
		f.Close()
	}
}

type QueryOpts struct {
	Range, IP, Status, Token, UA, SubPrefix string
	SubOnly                                 bool
	BlockOnly                               bool
	Limit                                   int
}

func (l *Logger) Query(o QueryOpts) []LogEntry {
	if o.Limit <= 0 || o.Limit > 5000 {
		o.Limit = 500
	}
	st := -1
	if o.Status != "" {
		if n, err := strconv.Atoi(o.Status); err == nil {
			st = n
		}
	}
	ua := strings.ToLower(o.UA)
	ring := make([]LogEntry, 0, o.Limit)
	next := 0
	forEachEntry(l.files(o.Range), func(e LogEntry) {
		if o.IP != "" && !strings.Contains(e.IP, o.IP) {
			return
		}
		if st >= 0 && e.Status != st {
			return
		}
		if o.Token != "" && !strings.Contains(e.Token, o.Token) {
			return
		}
		if ua != "" && !strings.Contains(strings.ToLower(e.UA), ua) {
			return
		}
		if o.SubOnly && (o.SubPrefix == "" || !logSubscriptionPathAllowed(e.Path, o.SubPrefix)) {
			return
		}
		if o.BlockOnly && e.Block == "" {
			return
		}
		if len(ring) < o.Limit {
			ring = append(ring, e)
		} else {
			ring[next] = e
			next = (next + 1) % o.Limit
		}
	})
	out := ring
	if len(ring) == o.Limit && next != 0 {
		out = make([]LogEntry, 0, len(ring))
		for i := 0; i < len(ring); i++ {
			out = append(out, ring[(next+i)%len(ring)])
		}
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i] // 最新在前
	}
	return out
}

// Import 合并外部 JSONL 日志：统一转换到服务器时区，按天归档、按整行去重、按时间排序。
func (l *Logger) Import(text string) (int, error) {
	byDay := map[string][]LogEntry{}
	sc := bufio.NewScanner(strings.NewReader(text))
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var e LogEntry
		if json.Unmarshal([]byte(line), &e) != nil || e.TS.IsZero() {
			continue
		}
		sanitizeLogEntry(&e)
		day := e.TS.Format(dayFmt)
		byDay[day] = append(byDay[day], e)
	}
	if len(byDay) == 0 {
		return 0, nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f != nil { // 重写文件前放掉当前句柄，之后 Write 会重新打开
		_ = l.f.Close()
		l.f, l.day, l.size = nil, "", 0
	}
	added := 0
	days := make([]string, 0, len(byDay))
	for day := range byDay {
		days = append(days, day)
	}
	sort.Strings(days)
	type output struct {
		path string
		data []byte
	}
	outputs := make([]output, 0, len(days))
	// 先为全部日期完成去重、排序和容量校验，避免后面的日期超限时已写入前面的日期。
	for _, day := range days {
		list := byDay[day]
		path := logFile(l.dir, day)
		seen := map[string]bool{}
		var all []LogEntry
		forEachEntry([]string{path}, func(e LogEntry) {
			sanitizeLogEntry(&e)
			b, _ := json.Marshal(e)
			if !seen[string(b)] {
				seen[string(b)] = true
				all = append(all, e)
			}
		})
		for _, e := range list {
			b, _ := json.Marshal(e)
			if !seen[string(b)] {
				seen[string(b)] = true
				all = append(all, e)
				added++
			}
		}
		sort.Slice(all, func(i, j int) bool { return all[i].TS.Before(all[j].TS) })
		var sb strings.Builder
		for _, e := range all {
			b, _ := json.Marshal(e)
			sb.Write(b)
			sb.WriteByte('\n')
		}
		if l.maxDayBytes > 0 && int64(sb.Len()) > l.maxDayBytes {
			return 0, fmt.Errorf("导入后 %s 日志将超过单日容量上限 %d MB，请拆分导入或提高上限", day, l.maxDayBytes>>20)
		}
		outputs = append(outputs, output{path: path, data: []byte(sb.String())})
	}
	for _, out := range outputs {
		if err := atomicWriteFile(out.path, out.data, 0o600); err != nil {
			return added, err
		}
		l.enforceTotalLocked("")
	}
	return added, nil
}

func (l *Logger) Cleanup(days int) (int, error) {
	if days < 1 {
		return 0, fmt.Errorf("天数须 >= 1")
	}
	// “保留 N 天”包含今天：N=5 时保留今天及之前 4 个日历日。
	cutoff := time.Now().AddDate(0, 0, -(days - 1)).Format(dayFmt)
	l.mu.Lock()
	defer l.mu.Unlock()
	files, _ := filepath.Glob(filepath.Join(l.dir, "access-*.jsonl"))
	sort.Strings(files)
	n := 0
	for _, p := range files {
		d := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(p), "access-"), ".jsonl")
		if len(d) != len(dayFmt) {
			continue
		}
		if d < cutoff { // ISO 日期字符串可直接比较
			if os.Remove(p) == nil {
				n++
			}
		}
	}
	keep := ""
	if l.day != "" {
		keep = logFile(l.dir, l.day)
	}
	n += l.enforceTotalLocked(keep)
	return n, nil
}

// enforceTotalLocked 删除最旧日志直到目录总量不超过上限；keep 指向当前正在写的文件，永不删除。
// 调用方必须持有 l.mu。
func (l *Logger) enforceTotalLocked(keep string) int {
	if l.maxTotalBytes <= 0 {
		return 0
	}
	files, _ := filepath.Glob(filepath.Join(l.dir, "access-*.jsonl"))
	sort.Strings(files)
	type item struct {
		path string
		size int64
	}
	items := make([]item, 0, len(files))
	var total int64
	for _, p := range files {
		if fi, err := os.Stat(p); err == nil {
			items = append(items, item{p, fi.Size()})
			total += fi.Size()
		}
	}
	removed := 0
	for _, it := range items {
		if total <= l.maxTotalBytes {
			break
		}
		if it.path == keep {
			continue
		}
		if os.Remove(it.path) == nil {
			total -= it.size
			removed++
		}
	}
	return removed
}

type KV struct {
	Key   string `json:"key"`
	Count int    `json:"count"`
}

type SuspToken struct {
	Token   string `json:"token"`
	IPCount int    `json:"ip_count"`
	Reqs    int    `json:"reqs"`
}

type SuspIP struct {
	IP         string `json:"ip"`
	TokenCount int    `json:"token_count"`
	Reqs       int    `json:"reqs"`
}

type HourBucket struct {
	Total   int `json:"total"`
	Blocked int `json:"blocked"`
}

type Analysis struct {
	Total      int            `json:"total"`
	Blocked    int            `json:"blocked"`
	UniqIPs    int            `json:"uniq_ips"`
	Hourly     [24]HourBucket `json:"hourly"`
	TopIPs     []KV           `json:"top_ips"`
	TopTokens  []KV           `json:"top_tokens"`
	SuspUA     []KV           `json:"susp_ua"`
	SuspTokens []SuspToken    `json:"susp_tokens"`
	SuspIPs    []SuspIP       `json:"susp_ips"`
}

func topKV(m map[string]int, n int) []KV {
	out := make([]KV, 0, len(m))
	for k, v := range m {
		out = append(out, KV{k, v})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Key < out[j].Key
	})
	if len(out) > n {
		out = out[:n]
	}
	return out
}

// AnalyzeToday 扫描当日日志做分组计数。黑名单Token仅从Token维度统计排除（Total/Hourly/IP计数仍计入，监控语义）。
func (l *Logger) AnalyzeToday(tokenBL map[string]bool, tokenIPThresh, ipTokenThresh int) Analysis {
	a := Analysis{}
	ipc := map[string]int{}
	tkc := map[string]int{}
	bua := map[string]int{}
	tokIPs := map[string]map[string]int{}
	ipToks := map[string]map[string]bool{}
	forEachEntry(l.files("today"), func(e LogEntry) {
		a.Total++
		ipc[e.IP]++
		h := &a.Hourly[e.TS.Local().Hour()]
		h.Total++
		if e.Block != "" {
			a.Blocked++
			h.Blocked++
			bua[e.UA]++
		}
		if e.Token == "" || tokenBL[e.Token] {
			return
		}
		tkc[e.Token]++
		if tokIPs[e.Token] == nil {
			tokIPs[e.Token] = map[string]int{}
		}
		tokIPs[e.Token][e.IP]++
		if ipToks[e.IP] == nil {
			ipToks[e.IP] = map[string]bool{}
		}
		ipToks[e.IP][e.Token] = true
	})
	a.UniqIPs = len(ipc)
	a.TopIPs = topKV(ipc, 20)
	a.TopTokens = topKV(tkc, 20)
	a.SuspUA = topKV(bua, 20)
	for t, ips := range tokIPs {
		if len(ips) >= tokenIPThresh {
			a.SuspTokens = append(a.SuspTokens, SuspToken{Token: t, IPCount: len(ips), Reqs: tkc[t]})
		}
	}
	sort.Slice(a.SuspTokens, func(i, j int) bool { return a.SuspTokens[i].IPCount > a.SuspTokens[j].IPCount })
	for ip, ts := range ipToks {
		if len(ts) >= ipTokenThresh {
			a.SuspIPs = append(a.SuspIPs, SuspIP{IP: ip, TokenCount: len(ts), Reqs: ipc[ip]})
		}
	}
	sort.Slice(a.SuspIPs, func(i, j int) bool { return a.SuspIPs[i].TokenCount > a.SuspIPs[j].TokenCount })
	if len(a.SuspTokens) > 50 {
		a.SuspTokens = a.SuspTokens[:50]
	}
	if len(a.SuspIPs) > 50 {
		a.SuspIPs = a.SuspIPs[:50]
	}
	return a
}

type RiskyToken struct {
	Token                  string    `json:"token"`
	CityCount              int       `json:"city_count"`               // 窗口内原始不同境内城市数
	ProvinceCount          int       `json:"province_count"`           // 窗口内原始不同境内省份数
	EffectiveCityCount     int       `json:"effective_city_count"`     // 达到每城请求/跨度条件的去重城市数（判定依据）
	EffectiveProvinceCount int       `json:"effective_province_count"` // 有效城市覆盖到的去重省份数（判定依据）
	Changes                int       `json:"changes"`                  // 有效城市间相邻跨市切换次数（仅参考）
	ProvinceChanges        int       `json:"province_changes"`         // 有效城市间相邻跨省切换次数（仅参考）
	Cities                 []string  `json:"cities"`                   // 原始城市，按时间顺序去重，最多30个
	Provinces              []string  `json:"provinces"`                // 原始省份，按时间顺序去重，最多30个
	EffectiveCities        []string  `json:"effective_cities"`         // 有效城市，按时间顺序去重，最多30个
	EffectiveProvinces     []string  `json:"effective_provinces"`      // 有效城市覆盖的省份，最多30个
	IPs                    int       `json:"ips"`
	Reqs                   int       `json:"reqs"`
	FirstTS                time.Time `json:"first_ts"`
	LastTS                 time.Time `json:"last_ts"`
}

// RiskRules 定义风险判定规则。
type RiskRules struct {
	Window       time.Duration
	MinCities    int
	MinProvinces int
	MinCityReqs  int
	MinCitySpan  time.Duration
	SubPath      string
}

func logSubscriptionPathAllowed(uri, subPath string) bool {
	if subPath == "" {
		return true
	}
	if uri == "" {
		return false
	}
	rawPath := uri
	if i := strings.IndexAny(rawPath, "?#"); i >= 0 {
		rawPath = rawPath[:i]
	}
	escaped := strings.ToLower(rawPath)
	if strings.Contains(escaped, "%2f") || strings.Contains(escaped, "%5c") {
		return false
	}
	decoded, err := url.PathUnescape(rawPath)
	if err != nil || strings.ContainsAny(decoded, "\\") || strings.Contains(decoded, "//") {
		return false
	}
	clean := pathpkg.Clean(decoded)
	if clean != decoded {
		if !(strings.HasSuffix(decoded, "/") && clean == strings.TrimSuffix(decoded, "/")) {
			return false
		}
		decoded = clean
	}
	if subPath == "/" {
		return decoded == "/"
	}
	return decoded == subPath || strings.HasPrefix(decoded, subPath+"/")
}

func riskEntryEligible(e LogEntry, rules RiskRules) bool {
	// 只有真正放行且上游成功的订阅拉取才代表客户端完成了一次 Token 使用。
	if e.Block != "" || e.Status < 200 || e.Status >= 300 {
		return false
	}
	return rules.SubPath == "" || logSubscriptionPathAllowed(e.Path, rules.SubPath)
}

// RiskyTokens 在有效境内城市中按去重口径判定：
// 有效城市数 ≥ MinCities 或有效省份数 ≥ MinProvinces 判为风险。
// 每城须先满足最少请求数与首末次请求跨度，过滤偶发定位和短时重试；
// 相邻切换次数仅作为展示参考，不单独触发，避免两地交替造成误报。
// 只有已放行且上游 2xx 的规范订阅请求参与；lookup 应只返回境内城市，exclude 跳过。
func (l *Logger) RiskyTokens(lookup func(ip string) string, rules RiskRules, exclude map[string]bool) []RiskyToken {
	cutoff := time.Now().Add(-rules.Window)
	cutDay := cutoff.Format(dayFmt)
	var files []string
	for _, p := range l.files("all") { // 只读覆盖窗口的日文件
		d := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(p), "access-"), ".jsonl")
		if d >= cutDay {
			files = append(files, p)
		}
	}
	cityOf := map[string]string{} // IP→城市查询缓存
	type cityStat struct {
		reqs        int
		first, last time.Time
		order       int
	}
	type acc struct {
		r             RiskyToken
		ips           map[string]bool
		cities        map[string]*cityStat
		cityOrder     []string
		provinceOrder []string
		provinceSeen  map[string]bool
		effective     map[string]bool
	}
	m := map[string]*acc{}
	forEachEntry(files, func(e LogEntry) {
		if e.Token == "" || exclude[e.Token] || e.TS.Before(cutoff) || !riskEntryEligible(e, rules) {
			return
		}
		a := m[e.Token]
		if a == nil {
			a = &acc{
				ips: map[string]bool{}, cities: map[string]*cityStat{},
				provinceSeen: map[string]bool{}, effective: map[string]bool{},
			}
			a.r.Token, a.r.FirstTS, a.r.LastTS = e.Token, e.TS, e.TS
			m[e.Token] = a
		}
		a.r.Reqs++
		if e.TS.Before(a.r.FirstTS) {
			a.r.FirstTS = e.TS
		}
		if e.TS.After(a.r.LastTS) {
			a.r.LastTS = e.TS
		}
		a.ips[e.IP] = true
		city, ok := cityOf[e.IP]
		if !ok {
			city = lookup(e.IP)
			cityOf[e.IP] = city
		}
		if city == "" {
			return
		}
		province := provinceOfCity(city)
		if province != "" && !a.provinceSeen[province] {
			a.provinceSeen[province] = true
			a.provinceOrder = append(a.provinceOrder, province)
		}
		s := a.cities[city]
		if s == nil {
			s = &cityStat{first: e.TS, last: e.TS, order: len(a.cityOrder)}
			a.cities[city] = s
			a.cityOrder = append(a.cityOrder, city)
		}
		s.reqs++
		if e.TS.Before(s.first) {
			s.first = e.TS
		}
		if e.TS.After(s.last) {
			s.last = e.TS
		}
	})

	risky := map[string]*acc{}
	for _, a := range m {
		for _, city := range a.cityOrder {
			if len(a.r.Cities) < 30 {
				a.r.Cities = append(a.r.Cities, city)
			}
			s := a.cities[city]
			if s == nil || s.reqs < rules.MinCityReqs || s.last.Sub(s.first) < rules.MinCitySpan {
				continue
			}
			a.effective[city] = true
			a.r.EffectiveCityCount++
			if len(a.r.EffectiveCities) < 30 {
				a.r.EffectiveCities = append(a.r.EffectiveCities, city)
			}
		}
		effectiveProvinceSeen := map[string]bool{}
		for _, city := range a.cityOrder {
			if !a.effective[city] {
				continue
			}
			province := provinceOfCity(city)
			if province != "" && !effectiveProvinceSeen[province] {
				effectiveProvinceSeen[province] = true
				a.r.EffectiveProvinceCount++
				if len(a.r.EffectiveProvinces) < 30 {
					a.r.EffectiveProvinces = append(a.r.EffectiveProvinces, province)
				}
			}
		}
		for i, province := range a.provinceOrder {
			if i >= 30 {
				break
			}
			a.r.Provinces = append(a.r.Provinces, province)
		}
		a.r.CityCount = len(a.cities)
		a.r.ProvinceCount = len(a.provinceOrder)
		a.r.IPs = len(a.ips)
		if a.r.EffectiveCityCount >= rules.MinCities || a.r.EffectiveProvinceCount >= rules.MinProvinces {
			risky[a.r.Token] = a
		}
	}

	// 第二遍只为已判为风险的 Token 收集相邻城市序列，避免把窗口内所有请求事件常驻内存。
	type visit struct {
		ts       time.Time
		city     string
		province string
		seq      int
	}
	events := map[string][]visit{}
	if len(risky) > 0 {
		seq := 0
		forEachEntry(files, func(e LogEntry) {
			if e.Token == "" || exclude[e.Token] || e.TS.Before(cutoff) || !riskEntryEligible(e, rules) {
				return
			}
			a := risky[e.Token]
			if a == nil {
				return
			}
			city := cityOf[e.IP]
			if city == "" || !a.effective[city] {
				return
			}
			events[e.Token] = append(events[e.Token], visit{ts: e.TS, city: city, province: provinceOfCity(city), seq: seq})
			seq++
		})
	}

	out := make([]RiskyToken, 0, len(risky))
	for token, a := range risky {
		ev := events[token]
		sort.SliceStable(ev, func(i, j int) bool {
			if ev[i].ts.Equal(ev[j].ts) {
				return ev[i].seq < ev[j].seq
			}
			return ev[i].ts.Before(ev[j].ts)
		})
		prevCity, prevProvince := "", ""
		for _, v := range ev {
			if prevCity != "" {
				if v.city != prevCity {
					a.r.Changes++
				}
				if prevProvince != "" && v.province != "" && v.province != prevProvince {
					a.r.ProvinceChanges++
				}
			}
			prevCity, prevProvince = v.city, v.province
		}
		out = append(out, a.r)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].EffectiveCityCount != out[j].EffectiveCityCount {
			return out[i].EffectiveCityCount > out[j].EffectiveCityCount
		}
		if out[i].EffectiveProvinceCount != out[j].EffectiveProvinceCount {
			return out[i].EffectiveProvinceCount > out[j].EffectiveProvinceCount
		}
		return out[i].Token < out[j].Token
	})
	return out
}

func provinceOfCity(city string) string {
	parts := strings.Fields(city)
	if len(parts) == 0 {
		return ""
	}
	province := parts[0]
	if parts[0] == "中国" {
		if len(parts) < 2 {
			return ""
		}
		province = parts[1]
	}
	for _, suffix := range []string{"维吾尔自治区", "壮族自治区", "回族自治区", "特别行政区", "自治区", "省", "市"} {
		if strings.HasSuffix(province, suffix) && len(province) > len(suffix) {
			return strings.TrimSuffix(province, suffix)
		}
	}
	return province
}

// TokenStats 黑名单Token监控：今天各Token被哪些IP拉取过几次。
func (l *Logger) TokenStats(tokens []string) map[string][]KV {
	want := map[string]bool{}
	for _, t := range tokens {
		want[t] = true
	}
	acc := map[string]map[string]int{}
	forEachEntry(l.files("today"), func(e LogEntry) {
		if e.Token == "" || !want[e.Token] {
			return
		}
		if acc[e.Token] == nil {
			acc[e.Token] = map[string]int{}
		}
		acc[e.Token][e.IP]++
	})
	res := map[string][]KV{}
	for t, m := range acc {
		res[t] = topKV(m, 20)
	}
	return res
}

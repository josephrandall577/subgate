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

type Logger struct {
	mu            sync.Mutex
	dir           string
	day           string
	f             *os.File
	size          int64
	maxDayBytes   int64
	maxTotalBytes int64
	totalBytes    int64
	totalKnown    bool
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
	e.City = ""
}

func NewLogger(dir string) (*Logger, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return &Logger{dir: dir, maxDayBytes: defaultLogMaxMBPerDay << 20, maxTotalBytes: defaultLogMaxTotalMB << 20}, nil
}

func (l *Logger) keepFile() string {
	if l.day == "" {
		return ""
	}
	return logFile(l.dir, l.day)
}

func (l *Logger) SetLimits(dayMB, totalMB int64) {
	if dayMB < 1 || totalMB < dayMB {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.maxDayBytes, l.maxTotalBytes = dayMB<<20, totalMB<<20
	l.enforceTotalLocked(l.keepFile())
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

func (l *Logger) openDayLocked(day string) error {
	if l.f != nil {
		_ = l.f.Close()
		l.f = nil
	}
	path := logFile(l.dir, day)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		l.recordWriteError(err)
		return err
	}
	var size int64
	if fi, err := f.Stat(); err == nil {
		size = fi.Size()
	}
	l.f, l.day, l.size = f, day, size
	l.enforceTotalLocked(path)
	return nil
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
	if l.f == nil || e.TS.Format(dayFmt) != l.day {
		if l.openDayLocked(e.TS.Format(dayFmt)) != nil {
			return
		}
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
		l.f, l.totalKnown = nil, false
		return
	}
	l.size += int64(n)
	if l.totalKnown {
		l.totalBytes += int64(n)
	}
	if l.maxTotalBytes > 0 && (!l.totalKnown || l.totalBytes > l.maxTotalBytes) {
		l.enforceTotalLocked(logFile(l.dir, l.day))
	}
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
	SubOnly, BlockOnly                      bool
	Limit, Offset                           int
}

func reverseEntries(out []LogEntry) {
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
}

// QueryPage 返回从最新记录开始的 offset 分页、匹配总数及是否还有更早记录。
func (l *Logger) QueryPage(o QueryOpts) ([]LogEntry, int, bool) {
	if o.Limit <= 0 || o.Limit > 5000 {
		o.Limit = 500
	}
	if o.Offset < 0 {
		o.Offset = 0
	}
	st := -1
	if o.Status != "" {
		if n, err := strconv.Atoi(o.Status); err == nil {
			st = n
		}
	}
	ua := strings.ToLower(o.UA)
	keep := func(e LogEntry) bool {
		return (o.IP == "" || strings.Contains(e.IP, o.IP)) &&
			(st < 0 || e.Status == st) &&
			(o.Token == "" || strings.Contains(e.Token, o.Token)) &&
			(ua == "" || strings.Contains(strings.ToLower(e.UA), ua)) &&
			(!o.SubOnly || (o.SubPrefix != "" && logSubscriptionPathAllowed(e.Path, o.SubPrefix))) &&
			(!o.BlockOnly || e.Block != "")
	}
	files := l.files(o.Range)
	if o.Offset == 0 {
		ring, next, total := make([]LogEntry, 0, o.Limit), 0, 0
		forEachEntry(files, func(e LogEntry) {
			if !keep(e) {
				return
			}
			total++
			if len(ring) < o.Limit {
				ring = append(ring, e)
			} else {
				ring[next] = e
				next = (next + 1) % o.Limit
			}
		})
		out := ring
		if len(ring) == o.Limit && next != 0 {
			out = append(append([]LogEntry{}, ring[next:]...), ring[:next]...)
		}
		reverseEntries(out)
		return out, total, total > len(out)
	}
	total := 0
	forEachEntry(files, func(e LogEntry) {
		if keep(e) {
			total++
		}
	})
	end := total - o.Offset
	if end <= 0 {
		return []LogEntry{}, total, false
	}
	start := max(0, end-o.Limit)
	page := make([]LogEntry, 0, end-start)
	index := 0
	forEachEntry(files, func(e LogEntry) {
		if !keep(e) {
			return
		}
		if index >= start && index < end {
			page = append(page, e)
		}
		index++
	})
	reverseEntries(page)
	return page, total, start > 0
}

func (l *Logger) Query(o QueryOpts) []LogEntry {
	out, _, _ := l.QueryPage(o)
	return out
}

// Import 合并外部 JSONL 日志：按服务器时区归档、整行去重并按时间排序。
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
		byDay[e.TS.Format(dayFmt)] = append(byDay[e.TS.Format(dayFmt)], e)
	}
	if len(byDay) == 0 {
		return 0, nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f != nil {
		_ = l.f.Close()
		l.f, l.day, l.size = nil, "", 0
	}
	l.totalKnown = false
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
	added := 0
	for _, day := range days {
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
		for _, e := range byDay[day] {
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
		outputs = append(outputs, output{path, []byte(sb.String())})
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
	cutoff := time.Now().AddDate(0, 0, -(days - 1)).Format(dayFmt)
	l.mu.Lock()
	defer l.mu.Unlock()
	files, _ := filepath.Glob(filepath.Join(l.dir, "access-*.jsonl"))
	sort.Strings(files)
	n := 0
	for _, p := range files {
		d := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(p), "access-"), ".jsonl")
		if len(d) == len(dayFmt) && d < cutoff && os.Remove(p) == nil {
			n++
		}
	}
	return n + l.enforceTotalLocked(l.keepFile()), nil
}

// enforceTotalLocked 删除最旧日志直到目录总量不超过上限；调用方必须持有 l.mu。
func (l *Logger) enforceTotalLocked(keep string) int {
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
	l.totalBytes, l.totalKnown = total, true
	if l.maxTotalBytes <= 0 {
		return 0
	}
	removed := 0
	for _, it := range items {
		if total <= l.maxTotalBytes {
			break
		}
		if it.path != keep && os.Remove(it.path) == nil {
			total -= it.size
			removed++
		}
	}
	l.totalBytes = total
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

// AnalyzeToday 扫描当日日志做分组计数；黑名单 Token 仅从 Token 维度排除。
func (l *Logger) AnalyzeToday(tokenBL map[string]bool, tokenIPThresh, ipTokenThresh int) Analysis {
	a := Analysis{}
	ipc, tkc, bua := map[string]int{}, map[string]int{}, map[string]int{}
	tokIPs, ipToks := map[string]map[string]int{}, map[string]map[string]bool{}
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
	a.UniqIPs, a.TopIPs, a.TopTokens, a.SuspUA = len(ipc), topKV(ipc, 20), topKV(tkc, 20), topKV(bua, 20)
	for t, ips := range tokIPs {
		if len(ips) >= tokenIPThresh {
			a.SuspTokens = append(a.SuspTokens, SuspToken{t, len(ips), tkc[t]})
		}
	}
	sort.Slice(a.SuspTokens, func(i, j int) bool { return a.SuspTokens[i].IPCount > a.SuspTokens[j].IPCount })
	for ip, ts := range ipToks {
		if len(ts) >= ipTokenThresh {
			a.SuspIPs = append(a.SuspIPs, SuspIP{ip, len(ts), ipc[ip]})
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
	CityCount              int       `json:"city_count"`
	ProvinceCount          int       `json:"province_count"`
	EffectiveCityCount     int       `json:"effective_city_count"`
	EffectiveProvinceCount int       `json:"effective_province_count"`
	Changes                int       `json:"changes"`
	ProvinceChanges        int       `json:"province_changes"`
	Cities                 []string  `json:"cities"`
	Provinces              []string  `json:"provinces"`
	EffectiveCities        []string  `json:"effective_cities"`
	EffectiveProvinces     []string  `json:"effective_provinces"`
	IPs                    int       `json:"ips"`
	Reqs                   int       `json:"reqs"`
	FirstTS                time.Time `json:"first_ts"`
	LastTS                 time.Time `json:"last_ts"`
}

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
	if strings.Contains(strings.ToLower(rawPath), "%2f") || strings.Contains(strings.ToLower(rawPath), "%5c") {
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
	return e.Block == "" && e.Status >= 200 && e.Status < 300 && (rules.SubPath == "" || logSubscriptionPathAllowed(e.Path, rules.SubPath))
}

// RiskyTokens 按有效境内城市/省份去重计数；每城须满足最少请求与首末跨度。
func (l *Logger) RiskyTokens(lookup func(ip string) string, rules RiskRules, exclude map[string]bool) []RiskyToken {
	cutoff := time.Now().Add(-rules.Window)
	cutDay := cutoff.Format(dayFmt)
	var files []string
	for _, p := range l.files("all") {
		d := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(p), "access-"), ".jsonl")
		if d >= cutDay {
			files = append(files, p)
		}
	}
	cityOf := map[string]string{}
	type cityStat struct {
		reqs        int
		first, last time.Time
	}
	type acc struct {
		r              RiskyToken
		ips, effective map[string]bool
		cities         map[string]*cityStat
		cityOrder      []string
	}
	m := map[string]*acc{}
	forEachEntry(files, func(e LogEntry) {
		if e.Token == "" || exclude[e.Token] || e.TS.Before(cutoff) || !riskEntryEligible(e, rules) {
			return
		}
		a := m[e.Token]
		if a == nil {
			a = &acc{ips: map[string]bool{}, cities: map[string]*cityStat{}, effective: map[string]bool{}}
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
		s := a.cities[city]
		if s == nil {
			s = &cityStat{first: e.TS, last: e.TS}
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
		rawProvince, effectiveProvince := map[string]bool{}, map[string]bool{}
		for _, city := range a.cityOrder {
			p := provinceOfCity(city)
			if p == "" {
				continue
			}
			if !rawProvince[p] {
				rawProvince[p] = true
				a.r.ProvinceCount++
				if len(a.r.Provinces) < 30 {
					a.r.Provinces = append(a.r.Provinces, p)
				}
			}
			if a.effective[city] && !effectiveProvince[p] {
				effectiveProvince[p] = true
				a.r.EffectiveProvinceCount++
				if len(a.r.EffectiveProvinces) < 30 {
					a.r.EffectiveProvinces = append(a.r.EffectiveProvinces, p)
				}
			}
		}
		a.r.CityCount, a.r.IPs = len(a.cities), len(a.ips)
		if a.r.EffectiveCityCount >= rules.MinCities || a.r.EffectiveProvinceCount >= rules.MinProvinces {
			risky[a.r.Token] = a
		}
	}
	type visit struct {
		ts      time.Time
		city, p string
		seq     int
	}
	events := map[string][]visit{}
	if len(risky) > 0 {
		seq := 0
		forEachEntry(files, func(e LogEntry) {
			if e.Token == "" || exclude[e.Token] || e.TS.Before(cutoff) || !riskEntryEligible(e, rules) {
				return
			}
			a := risky[e.Token]
			city := cityOf[e.IP]
			if a == nil || city == "" || !a.effective[city] {
				return
			}
			events[e.Token] = append(events[e.Token], visit{e.TS, city, provinceOfCity(city), seq})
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
				if prevProvince != "" && v.p != "" && v.p != prevProvince {
					a.r.ProvinceChanges++
				}
			}
			prevCity, prevProvince = v.city, v.p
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
	if province == "中国" {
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

// TokenStats 黑名单 Token 监控：今天各 Token 被哪些 IP 拉取过几次。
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

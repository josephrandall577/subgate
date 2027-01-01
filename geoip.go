package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/oschwald/maxminddb-golang/v2"
)

const (
	defaultGeoCNURL       = "https://github.com/ljxi/GeoCN/releases/download/v26.4.19/GeoCN.mmdb"
	defaultGeoDBURL       = "https://github.com/P3TERX/GeoLite.mmdb/releases/download/2026.12.31/GeoLite2-City.mmdb"
	defaultGeoCNHash      = "9d81ae1a050ab53011821739654735c2f6dd49a91903ba2ceacc30af58df3682"
	defaultGeoDBHash      = "7d31a83471076c7fa2c2bdd9304e6bb340fc748b79f749074a5ba16ff2587c31"
	legacyDefaultGeoCNURL = "https://github.com/ljxi/GeoCN/releases/latest/download/GeoCN.mmdb"
	legacyDefaultGeoDBURL = "https://github.com/P3TERX/GeoLite.mmdb/releases/latest/download/GeoLite2-City.mmdb"
)

type geoDB struct {
	name, path string
	rd         atomic.Pointer[maxminddb.Reader]
	err        atomic.Pointer[string]
}

type GeoIP struct {
	cn, city       geoDB
	mu             sync.Mutex
	version        atomic.Uint64
	refreshRunning atomic.Bool
}

func NewGeoIP(cnPath, cityPath string) *GeoIP {
	g := &GeoIP{cn: geoDB{name: "GeoCN（中国大陆）", path: cnPath}, city: geoDB{name: "GeoLite2-City（全球）", path: cityPath}}
	for _, d := range []*geoDB{&g.cn, &g.city} {
		if rd, err := maxminddb.Open(d.path); err == nil {
			d.rd.Store(rd)
		}
	}
	return g
}

func (g *GeoIP) Lookup(a netip.Addr) string { c, _ := g.lookup(a); return c }

func (g *GeoIP) lookup(a netip.Addr) (string, bool) {
	if !a.IsValid() || a.IsLoopback() || a.IsPrivate() {
		return "", false
	}
	if c, m := lookupIn(g.cn.rd.Load(), a); c != "" {
		return c, m
	}
	return lookupIn(g.city.rd.Load(), a)
}

func pickName(m map[string]string) string {
	if v := m["zh-CN"]; v != "" {
		return v
	}
	return m["en"]
}

func lookupIn(rd *maxminddb.Reader, a netip.Addr) (string, bool) {
	if rd == nil {
		return "", false
	}
	res := rd.Lookup(a)
	if !res.Found() {
		return "", false
	}
	// GeoCN v26+ 行政区划代码；该库仅收录中国大陆 IP。
	var dc struct {
		Code any `maxminddb:"division_code"`
	}
	if res.Decode(&dc) == nil && dc.Code != nil {
		if s := cnDivision(fmt.Sprint(dc.Code)); s != "" {
			return s, true
		}
	}
	// GeoLite2-City；大陆判定看国家码 CN（港澳台为 HK/MO/TW）。
	var g2 struct {
		Country struct {
			ISO   string            `maxminddb:"iso_code"`
			Names map[string]string `maxminddb:"names"`
		} `maxminddb:"country"`
		Subs []struct {
			Names map[string]string `maxminddb:"names"`
		} `maxminddb:"subdivisions"`
		City struct {
			Names map[string]string `maxminddb:"names"`
		} `maxminddb:"city"`
	}
	if res.Decode(&g2) == nil && pickName(g2.City.Names) != "" {
		parts := []string{pickName(g2.Country.Names)}
		if len(g2.Subs) > 0 {
			parts = append(parts, pickName(g2.Subs[0].Names))
		}
		parts = append(parts, pickName(g2.City.Names))
		out := parts[:0]
		for _, p := range parts {
			if p != "" {
				out = append(out, p)
			}
		}
		return strings.Join(out, " "), g2.Country.ISO == "CN"
	}
	// 旧版社区库扁平字段。
	var flat struct {
		Province string `maxminddb:"province"`
		City     string `maxminddb:"city"`
	}
	if res.Decode(&flat) == nil && flat.City != "" {
		return strings.TrimSpace(flat.Province + " " + flat.City), true
	}
	return "", false
}

// cnDivision 行政区划代码 → "省 市"；直辖市归并到市。
func cnDivision(code string) string {
	if len(code) < 6 {
		return ""
	}
	p := cnProvince[code[:2]]
	switch code[:2] {
	case "11", "12", "31", "50":
		return p
	}
	if code[2:4] == "00" {
		return ""
	}
	if c := cnCity[code[:4]]; c != "" {
		return c
	}
	if p != "" {
		return p + " " + code[:4]
	}
	return ""
}

func (g *GeoIP) LookupIP(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ""
	}
	return g.Lookup(a.Unmap())
}

// LookupCNIP 仅中国大陆 IP 返回城市；风险检测专用。
func (g *GeoIP) LookupCNIP(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ""
	}
	if c, mainland := g.lookup(a.Unmap()); mainland {
		return c
	}
	return ""
}

var geoHTTP = &http.Client{Timeout: 10 * time.Minute}

// Refresh 逐库下载→校验→原子替换；任一失败保留旧数据。
func (g *GeoIP) Refresh(cnURL, cityURL, cnHash, cityHash string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.refreshRunning.Store(true)
	defer g.refreshRunning.Store(false)
	g.refreshOne(&g.cn, cnURL, defaultGeoCNURL, cnHash, defaultGeoCNHash)
	g.refreshOne(&g.city, cityURL, defaultGeoDBURL, cityHash, defaultGeoDBHash)
}

func (g *GeoIP) refreshOne(d *geoDB, url, def, expectedHash, defHash string) {
	if url == "" {
		url, expectedHash = def, defHash
	}
	if err := download(g, d, url, expectedHash); err != nil {
		d.err.Store(errPtr(err))
		log.Printf("GeoIP库更新失败(%s): %v（保留旧库）", d.name, err)
		return
	}
	d.err.Store(nil)
	log.Printf("GeoIP库更新完成(%s)", d.name)
}

func download(g *GeoIP, d *geoDB, url, expectedHash string) error {
	resp, err := geoHTTP.Get(url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("http %d", resp.StatusCode)
	}
	tmp := d.path + ".tmp"
	f, err := os.Create(tmp)
	if err != nil {
		return err
	}
	const limit = int64(512 << 20)
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, limit+1))
	if err == nil && n > limit {
		err = fmt.Errorf("mmdb 超过 %d MB 安全上限", limit>>20)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		if got := hex.EncodeToString(h.Sum(nil)); expectedHash != "" && !strings.EqualFold(got, expectedHash) {
			err = fmt.Errorf("SHA-256 校验失败：期望 %s，实际 %s", expectedHash, got)
		}
	}
	var rd *maxminddb.Reader
	if err == nil {
		if rd, err = maxminddb.Open(tmp); err != nil {
			err = fmt.Errorf("mmdb 校验失败: %w", err)
		}
	}
	if err == nil {
		err = os.Rename(tmp, d.path)
	}
	if err != nil {
		if rd != nil {
			rd.Close()
		}
		os.Remove(tmp)
		return err
	}
	if old := d.rd.Swap(rd); old != nil {
		time.AfterFunc(time.Minute, func() { old.Close() })
	}
	g.version.Add(1)
	return nil
}

type GeoDBStatus struct {
	Name    string    `json:"name"`
	Loaded  bool      `json:"loaded"`
	Type    string    `json:"type,omitempty"`
	Size    int64     `json:"size"`
	MTime   time.Time `json:"mtime"`
	Err     string    `json:"err,omitempty"`
	Running bool      `json:"running"`
}

func (g *GeoIP) Status() []GeoDBStatus {
	out := make([]GeoDBStatus, 0, 2)
	for _, d := range []*geoDB{&g.cn, &g.city} {
		st := GeoDBStatus{Name: d.name, Running: g.RefreshRunning()}
		if rd := d.rd.Load(); rd != nil {
			st.Loaded, st.Type = true, rd.Metadata.DatabaseType
		}
		if fi, err := os.Stat(d.path); err == nil {
			st.Size, st.MTime = fi.Size(), fi.ModTime()
		}
		if e := d.err.Load(); e != nil {
			st.Err = *e
		}
		out = append(out, st)
	}
	return out
}

func (g *GeoIP) Loaded() bool         { return g.cn.rd.Load() != nil || g.city.rd.Load() != nil }
func (g *GeoIP) RiskReady() bool      { return g.cn.rd.Load() != nil }
func (g *GeoIP) Version() uint64      { return g.version.Load() }
func (g *GeoIP) RefreshRunning() bool { return g.refreshRunning.Load() }

func (g *GeoIP) StartRefresh(cnURL, cityURL, cnHash, cityHash string) bool {
	if !g.refreshRunning.CompareAndSwap(false, true) {
		return false
	}
	go g.Refresh(cnURL, cityURL, cnHash, cityHash)
	return true
}

func stale(d *geoDB) bool {
	fi, err := os.Stat(d.path)
	return err != nil || d.rd.Load() == nil || time.Since(fi.ModTime()) > 7*24*time.Hour
}

func (g *GeoIP) AutoRefresh(s *Store) {
	check := func() {
		if g.RefreshRunning() {
			return
		}
		cfg := s.Config()
		g.mu.Lock()
		defer g.mu.Unlock()
		needCN, needCity := stale(&g.cn), stale(&g.city)
		if !needCN && !needCity {
			return
		}
		g.refreshRunning.Store(true)
		defer g.refreshRunning.Store(false)
		if needCN {
			g.refreshOne(&g.cn, cfg.GeoCNURL, defaultGeoCNURL, cfg.GeoCNHash, defaultGeoCNHash)
		}
		if needCity {
			g.refreshOne(&g.city, cfg.GeoDBURL, defaultGeoDBURL, cfg.GeoDBHash, defaultGeoDBHash)
		}
	}
	check()
	for range time.Tick(12 * time.Hour) {
		check()
	}
}

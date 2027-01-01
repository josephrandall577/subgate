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

// 双库：GeoCN 提供中国大陆城市级精度（GeoLite2 对大陆 IPv4 基本只有国家级），GeoLite2 兜底境外。
// 地址均可在设置页替换，任意 mmdb 均可（Lookup 自动识别三种字段结构）。
const (
	defaultGeoCNURL       = "https://github.com/ljxi/GeoCN/releases/download/v26.4.19/GeoCN.mmdb"
	defaultGeoDBURL       = "https://github.com/P3TERX/GeoLite.mmdb/releases/download/2026.12.31/GeoLite2-City.mmdb"
	defaultGeoCNHash      = "9d81ae1a050ab53011821739654735c2f6dd49a91903ba2ceacc30af58df3682"
	defaultGeoDBHash      = "7d31a83471076c7fa2c2bdd9304e6bb340fc748b79f749074a5ba16ff2587c31"
	legacyDefaultGeoCNURL = "https://github.com/ljxi/GeoCN/releases/latest/download/GeoCN.mmdb"
	legacyDefaultGeoDBURL = "https://github.com/P3TERX/GeoLite.mmdb/releases/latest/download/GeoLite2-City.mmdb"
)

type geoDB struct {
	name string
	path string
	rd   atomic.Pointer[maxminddb.Reader]
	err  atomic.Pointer[string]
}

// GeoIP 城市级 IP 定位库，供风险 Token 检测与日志标注。
type GeoIP struct {
	cn             geoDB      // 中国大陆库，优先查询
	city           geoDB      // 全球库，兜底
	mu             sync.Mutex // 序列化下载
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

// Lookup 返回城市级定位串（如 "浙江省 杭州市"），境内境外都报（日志标注用）。
// 无城市级数据（内网 IP、库未命中、仅国家/省级）返回空串。
func (g *GeoIP) Lookup(a netip.Addr) string {
	c, _ := g.lookup(a)
	return c
}

func (g *GeoIP) lookup(a netip.Addr) (city string, mainland bool) {
	if !a.IsValid() || a.IsLoopback() || a.IsPrivate() {
		return "", false
	}
	if c, m := lookupIn(g.cn.rd.Load(), a); c != "" {
		return c, m
	}
	return lookupIn(g.city.rd.Load(), a)
}

func lookupIn(rd *maxminddb.Reader, a netip.Addr) (string, bool) {
	if rd == nil {
		return "", false
	}
	res := rd.Lookup(a)
	if !res.Found() {
		return "", false
	}
	// 结构1：GeoCN v26+，行政区划代码（数值或字符串）；该库仅收录中国大陆 IP
	var dc struct {
		Code any `maxminddb:"division_code"`
	}
	if res.Decode(&dc) == nil && dc.Code != nil {
		if s := cnDivision(fmt.Sprint(dc.Code)); s != "" {
			return s, true
		}
	}
	// 结构2：GeoLite2-City，city/subdivisions/country 对象；大陆判定看国家码 CN（港澳台为 HK/MO/TW）
	pick := func(m map[string]string) string {
		if v := m["zh-CN"]; v != "" {
			return v
		}
		return m["en"]
	}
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
	if res.Decode(&g2) == nil && pick(g2.City.Names) != "" {
		parts := []string{pick(g2.Country.Names)}
		if len(g2.Subs) > 0 {
			parts = append(parts, pick(g2.Subs[0].Names))
		}
		parts = append(parts, pick(g2.City.Names))
		var out []string
		for _, p := range parts {
			if p != "" {
				out = append(out, p)
			}
		}
		return strings.Join(out, " "), g2.Country.ISO == "CN"
	}
	// 结构3：旧版 GeoCN 等社区库（仅中国），扁平字符串字段；类型不符时 Decode 出错落到这里
	var flat struct {
		Province string `maxminddb:"province"`
		City     string `maxminddb:"city"`
	}
	if res.Decode(&flat) == nil && flat.City != "" {
		return strings.TrimSpace(flat.Province + " " + flat.City), true
	}
	return "", false
}

// cnDivision 行政区划代码 → "省 市"。省级码（无城市信息）返回空；直辖市归并到市（避免 3100xx/3101xx 视为不同城市）。
func cnDivision(code string) string {
	if len(code) < 6 {
		return ""
	}
	p := cnProvince[code[:2]]
	switch code[:2] {
	case "11", "12", "31", "50": // 直辖市：市=省
		return p
	}
	if code[2:4] == "00" {
		return "" // 省级码，城市未知
	}
	if c := cnCity[code[:4]]; c != "" {
		return c
	}
	if p != "" { // 区划表未收录（省直辖县级等罕见码）：省+市级码前缀，键仍稳定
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

// LookupCNIP 仅中国大陆 IP 返回城市，其余（境外/港澳台/未知）返空。风险检测专用：
// 客户端常经代理隧道更新订阅，来源是机场境外出口节点，不代表人的位置，计入会误报。
// 大陆判定：GeoCN 命中（该库仅大陆）或 GeoLite2 国家码 CN。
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

// Refresh 逐库下载→mmdb 校验→原子替换。任一失败保留该库旧数据。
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
		msg := err.Error()
		d.err.Store(&msg)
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
	const maxGeoDBBytes = int64(512 << 20)
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, maxGeoDBBytes+1))
	if err == nil && n > maxGeoDBBytes {
		err = fmt.Errorf("mmdb 超过 %d MB 安全上限", maxGeoDBBytes>>20)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(tmp)
		return err
	}
	gotHash := hex.EncodeToString(h.Sum(nil))
	if expectedHash != "" && !strings.EqualFold(gotHash, expectedHash) {
		os.Remove(tmp)
		return fmt.Errorf("SHA-256 校验失败：期望 %s，实际 %s", expectedHash, gotHash)
	}
	rd, err := maxminddb.Open(tmp) // 先校验再替换
	if err != nil {
		os.Remove(tmp)
		return fmt.Errorf("mmdb 校验失败: %w", err)
	}
	if err := os.Rename(tmp, d.path); err != nil {
		rd.Close()
		os.Remove(tmp)
		return err
	}
	if old := d.rd.Swap(rd); old != nil {
		time.AfterFunc(time.Minute, func() { old.Close() }) // 宽限期后关旧 mmap；在途查询微秒级，1分钟绰绰有余
	}
	g.version.Add(1)
	return nil
}

type GeoDBStatus struct {
	Name    string    `json:"name"`
	Loaded  bool      `json:"loaded"`
	Type    string    `json:"type,omitempty"` // mmdb 元数据中的库类型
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

func (g *GeoIP) Loaded() bool {
	return g.cn.rd.Load() != nil || g.city.rd.Load() != nil
}

// RiskReady 表示大陆城市库已加载，风控至少具备城市级判定基础。
// geo_loaded 仍保留“任一库已加载”的兼容语义，不能单独用于风控就绪判断。
func (g *GeoIP) RiskReady() bool {
	return g.cn.rd.Load() != nil
}

func (g *GeoIP) Version() uint64 { return g.version.Load() }

func (g *GeoIP) RefreshRunning() bool { return g.refreshRunning.Load() }

// StartRefresh 后台刷新两库；已有刷新时返回 false，避免重复下载。
func (g *GeoIP) StartRefresh(cnURL, cityURL, cnHash, cityHash string) bool {
	if !g.refreshRunning.CompareAndSwap(false, true) {
		return false
	}
	go func() {
		g.Refresh(cnURL, cityURL, cnHash, cityHash)
	}()
	return true
}

func stale(d *geoDB) bool {
	fi, err := os.Stat(d.path)
	return err != nil || d.rd.Load() == nil || time.Since(fi.ModTime()) > 7*24*time.Hour
}

// AutoRefresh 启动时缺库或超7天则下载，此后每12小时检查一次；只下载过期的库。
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

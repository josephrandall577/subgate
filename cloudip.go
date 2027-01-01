package main

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/netip"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	defaultASNTemplate       = "https://raw.githubusercontent.com/ipverse/asn-ip/40ffa5748c259b53601693136b2c0c2edeab875e/as/%d/%s"
	legacyDefaultASNTemplate = "https://raw.githubusercontent.com/ipverse/asn-ip/master/as/%d/%s"
)

var cloudProviders = []struct {
	Key, Name string
	ASNs      []int
}{
	{"aliyun", "阿里云", []int{37963, 45102}}, {"tencent", "腾讯云", []int{45090, 132203}}, {"huawei", "华为云", []int{136907, 55990}},
	{"bytedance", "字节/火山引擎", []int{396986, 137718}}, {"google", "Google Cloud", []int{396982}}, {"aws", "AWS", []int{16509, 14618}},
	{"azure", "Azure", []int{8075}}, {"digitalocean", "DigitalOcean", []int{14061}}, {"ucloud", "UCloud", []int{135377}}, {"vultr", "Vultr", []int{20473}},
}

type providerData struct {
	Name     string    `json:"name"`
	Fetched  time.Time `json:"fetched,omitempty"`
	Err      string    `json:"err,omitempty"`
	CIDRs    []string  `json:"cidrs"`
	prefixes []netip.Prefix
}
type prefixNode struct {
	child    [2]*prefixNode
	provider string
}
type prefixRoots struct{ v4, v6 *prefixNode }

type CloudIPs struct {
	mu             sync.RWMutex
	refreshMu      sync.Mutex
	path           string
	data           map[string]*providerData
	roots          atomic.Pointer[prefixRoots]
	refreshRunning atomic.Bool
	loadErr        atomic.Pointer[string]
	saveErr        atomic.Pointer[string]
}

func errPtr(err error) *string {
	if err == nil {
		return nil
	}
	s := err.Error()
	return &s
}
func errText(p *atomic.Pointer[string]) string {
	if v := p.Load(); v != nil {
		return *v
	}
	return ""
}

func NewCloudIPs(path string) *CloudIPs {
	c := &CloudIPs{path: path, data: map[string]*providerData{}}
	if b, err := os.ReadFile(path); err == nil {
		if err := json.Unmarshal(b, &c.data); err != nil {
			c.loadErr.Store(errPtr(err))
			c.data = map[string]*providerData{}
			log.Printf("云IP缓存解析失败，忽略旧缓存: %v", err)
		}
	} else if !os.IsNotExist(err) {
		c.loadErr.Store(errPtr(err))
	}
	c.rebuild()
	return c
}

func addrBits(a netip.Addr) ([]byte, int) {
	if a.Is4() {
		v := a.As4()
		return v[:], 32
	}
	v := a.As16()
	return v[:], 128
}

func insertPrefix(root **prefixNode, p netip.Prefix, provider string) {
	p = p.Masked()
	a, bits := p.Addr(), p.Bits()
	if a.Is4In6() {
		if bits < 96 {
			return
		}
		a, bits = a.Unmap(), bits-96
	}
	if !a.IsValid() || root == nil {
		return
	}
	b, _ := addrBits(a)
	if *root == nil {
		*root = &prefixNode{}
	}
	n := *root
	for i := 0; i < bits; i++ {
		bit := (b[i/8] >> (7 - uint(i%8))) & 1
		if n.child[bit] == nil {
			n.child[bit] = &prefixNode{}
		}
		n = n.child[bit]
	}
	n.provider = provider
}

func lookupPrefix(root *prefixNode, a netip.Addr) string {
	a = a.Unmap()
	if root == nil || !a.IsValid() {
		return ""
	}
	b, bits := addrBits(a)
	n, found := root, ""
	for i := 0; i < bits && n != nil; i++ {
		if n.provider != "" {
			found = n.provider
		}
		n = n.child[(b[i/8]>>(7-uint(i%8)))&1]
	}
	if n != nil && n.provider != "" {
		found = n.provider
	}
	return found
}

func (c *CloudIPs) rebuild() {
	roots := &prefixRoots{}
	keys := make([]string, 0, len(c.data))
	for k := range c.data {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, key := range keys {
		d := c.data[key]
		d.prefixes = d.prefixes[:0]
		for _, s := range d.CIDRs {
			p, err := netip.ParsePrefix(s)
			if err != nil {
				continue
			}
			p = p.Masked()
			d.prefixes = append(d.prefixes, p)
			a := p.Addr()
			if a.Is4() || (a.Is4In6() && p.Bits() >= 96) {
				insertPrefix(&roots.v4, p, d.Name)
			} else {
				insertPrefix(&roots.v6, p, d.Name)
			}
		}
	}
	c.roots.Store(roots)
}

func (c *CloudIPs) Match(a netip.Addr) string {
	roots := c.roots.Load()
	if roots == nil || !a.IsValid() {
		return ""
	}
	if a.Unmap().Is4() {
		return lookupPrefix(roots.v4, a)
	}
	return lookupPrefix(roots.v6, a)
}

type CloudStatus struct {
	Key     string    `json:"key"`
	Name    string    `json:"name"`
	Count   int       `json:"count"`
	Fetched time.Time `json:"fetched"`
	Err     string    `json:"err,omitempty"`
	Running bool      `json:"running"`
}

func (c *CloudIPs) Status() []CloudStatus {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out, running := make([]CloudStatus, 0, len(cloudProviders)), c.refreshRunning.Load()
	for _, pv := range cloudProviders {
		st := CloudStatus{Key: pv.Key, Name: pv.Name, Running: running}
		if d := c.data[pv.Key]; d != nil {
			st.Count, st.Fetched, st.Err = len(d.CIDRs), d.Fetched, d.Err
		}
		out = append(out, st)
	}
	return out
}

func (c *CloudIPs) LoadError() string    { return errText(&c.loadErr) }
func (c *CloudIPs) SaveError() string    { return errText(&c.saveErr) }
func (c *CloudIPs) RefreshRunning() bool { return c.refreshRunning.Load() }

var cloudHTTP = &http.Client{Timeout: 30 * time.Second}

func fetchCIDRs(url string) ([]string, error) {
	resp, err := cloudHTTP.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("http %d", resp.StatusCode)
	}
	const limit = int64(8 << 20)
	if resp.ContentLength > limit {
		return nil, fmt.Errorf("响应超过 %d MB 安全上限", limit>>20)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("响应超过 %d MB 安全上限", limit>>20)
	}
	var out []string
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if p, err := netip.ParsePrefix(line); err == nil {
			out = append(out, p.Masked().String())
		}
	}
	return out, nil
}

func fetchProvider(name string, asns []int, tmpl string) *providerData {
	var cidrs []string
	for _, asn := range asns {
		for _, kind := range []string{"ipv4-aggregated.txt", "ipv6-aggregated.txt"} {
			list, err := fetchCIDRs(fmt.Sprintf(tmpl, asn, kind))
			if err != nil {
				label := fmt.Sprintf("AS%d", asn)
				if kind != "ipv4-aggregated.txt" {
					label += " v6"
				}
				return &providerData{Name: name, Err: fmt.Sprintf("%s: %v", label, err)}
			}
			cidrs = append(cidrs, list...)
		}
	}
	if len(cidrs) == 0 {
		return &providerData{Name: name, Err: "空数据"}
	}
	return &providerData{Name: name, Fetched: time.Now(), CIDRs: cidrs}
}

// Refresh 并发按厂商刷新；任一厂商失败保留旧数据，不用半份数据覆盖。
func (c *CloudIPs) Refresh(tmpl string) {
	c.refreshMu.Lock()
	defer c.refreshMu.Unlock()
	c.refreshRunning.Store(true)
	defer c.refreshRunning.Store(false)
	if tmpl == "" {
		tmpl = defaultASNTemplate
	}
	results := make([]*providerData, len(cloudProviders))
	var wg sync.WaitGroup
	for i, pv := range cloudProviders {
		wg.Add(1)
		go func(i int, pv struct {
			Key, Name string
			ASNs      []int
		}) {
			defer wg.Done()
			results[i] = fetchProvider(pv.Name, pv.ASNs, tmpl)
		}(i, pv)
	}
	wg.Wait()
	c.mu.Lock()
	defer c.mu.Unlock()
	refreshSucceeded := false
	for i, pv := range cloudProviders {
		r := results[i]
		if r == nil {
			continue
		}
		if r.Err != "" {
			log.Printf("云IP库刷新失败(%s): %s，保留旧数据", pv.Name, r.Err)
			if old := c.data[pv.Key]; old != nil {
				old.Err, old.Name = r.Err, pv.Name
			} else {
				c.data[pv.Key] = r
			}
			continue
		}
		c.data[pv.Key] = r
		refreshSucceeded = true
	}
	c.rebuild()
	if err := writeJSONFile(c.path, c.data); err != nil {
		c.saveErr.Store(errPtr(err))
		log.Printf("云IP缓存写盘失败（运行态仍已更新）: %v", err)
	} else {
		c.saveErr.Store(nil)
		if refreshSucceeded {
			c.loadErr.Store(nil)
		}
	}
	log.Printf("云厂商IP库刷新完成")
}

func (c *CloudIPs) StartRefresh(tmpl string) bool {
	if !c.refreshRunning.CompareAndSwap(false, true) {
		return false
	}
	go c.Refresh(tmpl)
	return true
}

// AutoRefresh 启动时缺数据或超过7天则刷新，此后每12小时检查一次。
func (c *CloudIPs) AutoRefresh(s *Store) {
	check := func() {
		if c.RefreshRunning() {
			return
		}
		need := false
		c.mu.RLock()
		for _, pv := range cloudProviders {
			if d := c.data[pv.Key]; d == nil || time.Since(d.Fetched) > 7*24*time.Hour {
				need = true
				break
			}
		}
		c.mu.RUnlock()
		if need {
			c.StartRefresh(s.Config().ASNURLTemplate)
		}
	}
	check()
	for range time.Tick(12 * time.Hour) {
		check()
	}
}

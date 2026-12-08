package proxy

import (
	"net"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
)

// siteStats 是站点的内存运行统计。
type siteStats struct {
	mu           sync.Mutex
	requests     uint64
	errors       uint64
	lastError    string
	lastErrorAt  time.Time
	lastAccessAt time.Time
}

// SiteStatus 是站点的运行状态。
type SiteStatus struct {
	Requests     uint64    `json:"requests"`
	Errors       uint64    `json:"errors"`
	LastError    string    `json:"last_error,omitempty"`
	LastErrorAt  time.Time `json:"last_error_at,omitzero"`
	LastAccessAt time.Time `json:"last_access_at,omitzero"`
}

func (s *siteStats) snapshot() SiteStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	return SiteStatus{Requests: s.requests, Errors: s.errors, LastError: s.lastError,
		LastErrorAt: s.lastErrorAt, LastAccessAt: s.lastAccessAt}
}

func (s *siteStats) access(now time.Time) {
	s.mu.Lock()
	s.requests++
	s.lastAccessAt = now
	s.mu.Unlock()
}

func (s *siteStats) fail(now time.Time, msg string) {
	s.mu.Lock()
	s.errors++
	s.lastError, s.lastErrorAt = msg, now
	s.mu.Unlock()
}

// route 是编译后的启用站点。
type route struct {
	site   Site
	prefix string
	allow  []netip.Prefix
	deny   []netip.Prefix
	auth   *basicChecker
	proxy  *httputil.ReverseProxy
	target *url.URL
	stats  *siteStats
}

// router 是不可变的匹配表，配置变更时整体替换。
type router struct {
	exact    map[string][]*route // 精确域名
	wild     map[string][]*route // "*.example.com" 以 "example.com" 为键
	redirect bool
}

func newRouter(routes []*route, redirect bool) *router {
	r := &router{exact: map[string][]*route{}, wild: map[string][]*route{}, redirect: redirect}
	for _, rt := range routes {
		for _, h := range rt.site.Hosts {
			if suffix, ok := strings.CutPrefix(h, "*."); ok {
				r.wild[suffix] = append(r.wild[suffix], rt)
			} else {
				r.exact[h] = append(r.exact[h], rt)
			}
		}
	}
	for _, m := range []map[string][]*route{r.exact, r.wild} {
		for _, list := range m {
			// 最长前缀优先；稳定排序保证等长时按配置顺序。
			slices.SortStableFunc(list, func(a, b *route) int { return len(b.prefix) - len(a.prefix) })
		}
	}
	return r
}

func (r *router) candidates(host string) [][]*route {
	var out [][]*route
	if list := r.exact[host]; len(list) > 0 {
		out = append(out, list)
	}
	if _, rest, ok := strings.Cut(host, "."); ok {
		if list := r.wild[rest]; len(list) > 0 {
			out = append(out, list)
		}
	}
	return out
}

// match 按 Host（精确优先于通配）和最长路径前缀选择站点。host 须已规范化。
func (r *router) match(host, path string) *route {
	for _, list := range r.candidates(host) {
		for _, rt := range list {
			if prefixMatch(rt.prefix, path) {
				return rt
			}
		}
	}
	return nil
}

func (r *router) hasHost(host string) bool { return len(r.candidates(host)) > 0 }

// certRoute 返回为该 SNI 配置了站点证书的站点（精确优先）。
func (r *router) certFiles(host string) (string, string) {
	for _, list := range r.candidates(host) {
		for _, rt := range list {
			if rt.site.TLS.CertFile != "" {
				return rt.site.TLS.CertFile, rt.site.TLS.KeyFile
			}
		}
	}
	return "", ""
}

func prefixMatch(prefix, path string) bool {
	if prefix == "/" {
		return true
	}
	return path == prefix || strings.HasPrefix(path, prefix+"/")
}

// hostOnly 去端口、去末尾点并转小写。
func hostOnly(hostport string) string {
	h := hostport
	if host, _, err := net.SplitHostPort(hostport); err == nil {
		h = host
	}
	h = strings.TrimSuffix(strings.Trim(h, "[]"), ".")
	return strings.ToLower(h)
}

// allowed 实现访问控制：deny 优先，allow 非空时只放行列表内。
func (rt *route) allowed(ip netip.Addr) bool {
	ip = ip.Unmap()
	for _, p := range rt.deny {
		if p.Contains(ip) {
			return false
		}
	}
	if len(rt.allow) == 0 {
		return true
	}
	for _, p := range rt.allow {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// clientIP 取自 RemoteAddr，不信任 X-Forwarded-For。
func clientIP(remote string) (netip.Addr, bool) {
	ap, err := netip.ParseAddrPort(remote)
	if err != nil {
		return netip.Addr{}, false
	}
	return ap.Addr().Unmap(), true
}

func parsePrefixes(list []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(list))
	for _, s := range list {
		if p, err := parseCIDR(s); err == nil {
			out = append(out, p)
		}
	}
	return out
}

// 站点冲突：两个启用站点存在相同的 (host, path_prefix)。
func findConflict(a Site, others []Site) (Site, string, bool) {
	if !a.Enabled {
		return Site{}, "", false
	}
	for _, b := range others {
		if !b.Enabled || b.ID == a.ID || a.PathPrefix != b.PathPrefix {
			continue
		}
		for _, h := range a.Hosts {
			if slices.Contains(b.Hosts, h) {
				return b, h, true
			}
		}
	}
	return Site{}, "", false
}

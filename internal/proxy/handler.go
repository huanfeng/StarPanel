package proxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"strconv"
	"strings"
	"time"
)

func (m *Manager) buildRoute(site Site, stats *siteStats) (*route, error) {
	target, err := parseUpstream(site.Upstream)
	if err != nil {
		return nil, err
	}
	rt := &route{
		site: site, prefix: site.PathPrefix, target: target, stats: stats,
		allow: parsePrefixes(site.Access.AllowCIDRs), deny: parsePrefixes(site.Access.DenyCIDRs),
	}
	if b := site.Access.BasicAuth; b != nil {
		if rt.auth, err = newBasicChecker(b); err != nil {
			return nil, err
		}
	}
	tr := m.transport[0]
	if site.UpstreamInsecureSkipTLS {
		tr = m.transport[1]
	}
	hasAuth := rt.auth != nil
	rt.proxy = &httputil.ReverseProxy{
		Transport:     tr,
		FlushInterval: -1,
		ErrorLog:      log.New(io.Discard, "", 0),
		Rewrite: func(pr *httputil.ProxyRequest) {
			if site.StripPrefix && site.PathPrefix != "/" {
				p := strings.TrimPrefix(pr.Out.URL.Path, site.PathPrefix)
				if !strings.HasPrefix(p, "/") {
					p = "/" + p
				}
				pr.Out.URL.Path, pr.Out.URL.RawPath = p, ""
			}
			pr.SetURL(target)
			pr.SetXForwarded()
			if site.PreserveHost {
				pr.Out.Host = pr.In.Host
			}
			if hasAuth {
				pr.Out.Header.Del("Authorization")
			}
			for k, v := range site.RequestHeaders {
				pr.Out.Header.Set(k, v)
			}
			pr.Out.Header.Set(hopHeader, m.hop)
		},
		ModifyResponse: func(resp *http.Response) error {
			for k, v := range site.ResponseHeaders {
				resp.Header.Set(k, v)
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if errors.Is(err, context.Canceled) || r.Context().Err() != nil {
				return // 客户端已断开，不算上游故障。
			}
			stats.fail(m.now(), err.Error())
			m.log.addLimited("upstream:"+site.ID, "error", "upstream",
				fmt.Sprintf("站点 %q 访问上游 %s 失败: %v", site.Name, site.Upstream, err))
			http.Error(w, "502 Bad Gateway", http.StatusBadGateway)
		},
	}
	return rt, nil
}

func hasDotSegments(path string) bool {
	for seg := range strings.SplitSeq(path, "/") {
		if seg == "." || seg == ".." {
			return true
		}
	}
	return false
}

func (m *Manager) serve(w http.ResponseWriter, r *http.Request) {
	if m.serveACMEChallenge(w, r) {
		return
	}
	rt := m.router.Load()
	if rt == nil {
		http.NotFound(w, r)
		return
	}
	if r.Header.Get(hopHeader) == m.hop {
		http.Error(w, "508 Loop Detected", http.StatusLoopDetected)
		return
	}
	if hasDotSegments(r.URL.Path) {
		http.Error(w, "400 Bad Request", http.StatusBadRequest)
		return
	}
	host := hostOnly(r.Host)
	if r.TLS == nil && rt.redirect && rt.hasHost(host) {
		if port := m.httpsPort.Load(); port > 0 {
			target := host
			if port != 443 {
				target = net.JoinHostPort(host, fmt.Sprint(port))
			}
			http.Redirect(w, r, "https://"+target+r.URL.RequestURI(), http.StatusPermanentRedirect)
			return
		}
	}
	site := rt.match(host, r.URL.Path)
	if site == nil {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, "<!doctype html><title>404</title><h1>404</h1><p>未配置此站点。</p>")
		return
	}
	site.stats.access(m.now())
	if ip, ok := clientIP(r.RemoteAddr); !ok || !site.allowed(ip) {
		http.Error(w, "403 Forbidden", http.StatusForbidden)
		return
	}
	if site.auth != nil && !m.checkBasicAuth(w, r, site) {
		return
	}
	site.proxy.ServeHTTP(w, r)
}

const acmeChallengePrefix = "/.well-known/acme-challenge/"

// serveACMEChallenge 仅处理明文 HTTP 的 GET 请求；命中时写出 keyAuth 并返回 true。
func (m *Manager) serveACMEChallenge(w http.ResponseWriter, r *http.Request) bool {
	fn := m.opts.ACMEChallenge
	if fn == nil || r.TLS != nil || r.Method != http.MethodGet || !strings.HasPrefix(r.URL.Path, acmeChallengePrefix) {
		return false
	}
	token := strings.TrimPrefix(r.URL.Path, acmeChallengePrefix)
	if token == "" || strings.Contains(token, "/") {
		return false
	}
	keyAuth, ok := fn(hostOnly(r.Host), token)
	if !ok {
		return false
	}
	w.Header().Set("Content-Type", "text/plain")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = io.WriteString(w, keyAuth)
	return true
}

// checkBasicAuth 返回是否通过。先查锁定（含缓存命中也不绕过），再校验；
// 被锁定的来源不会触发 PBKDF2。没有携带凭据的请求不计入失败（浏览器首次请求本就没有）。
func (m *Manager) checkBasicAuth(w http.ResponseWriter, r *http.Request, site *route) bool {
	ip, _ := clientIP(r.RemoteAddr)
	key := limiterKey(ip)
	if wait, locked := m.limiter.blocked(key); locked {
		w.Header().Set("Retry-After", retrySeconds(wait))
		http.Error(w, "429 Too Many Requests", http.StatusTooManyRequests)
		return false
	}
	user, pass, ok := r.BasicAuth()
	// 状态表被占满、共享预算用尽时，无法登记的来源只放行"刚验证过的有效凭据"，
	// 这样攻击者占满状态表也不会把合法用户一并锁在外面；猜测永远命不中缓存，仍被拒绝。
	if wait, over := m.limiter.overflowBlocked(key); over && !(ok && site.auth.cached(user, pass)) {
		w.Header().Set("Retry-After", retrySeconds(wait))
		http.Error(w, "429 Too Many Requests", http.StatusTooManyRequests)
		return false
	}
	if ok {
		switch site.auth.check(user, pass, m.authSem) {
		case authOK:
			return true
		case authBusy:
			w.Header().Set("Retry-After", "1")
			http.Error(w, "503 Service Unavailable", http.StatusServiceUnavailable)
			return false
		}
		m.limiter.fail(key)
	}
	w.Header().Set("WWW-Authenticate", `Basic realm="StarPanel", charset="UTF-8"`)
	http.Error(w, "401 Unauthorized", http.StatusUnauthorized)
	return false
}

func retrySeconds(d time.Duration) string {
	return strconv.Itoa(int((d + time.Second - 1) / time.Second))
}

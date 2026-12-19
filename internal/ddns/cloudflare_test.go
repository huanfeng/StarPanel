package ddns

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
)

const testToken = "cf-secret-token"

type fakeCF struct {
	mu       sync.Mutex
	zones    map[string]string // zone 名 -> id
	records  map[string]*cfRecord
	requests []string
	failWith string // 非空时所有 dns_records 请求返回此错误文字
	nextID   int
}

func newFakeCF() *fakeCF {
	return &fakeCF{zones: map[string]string{"example.com": strings.Repeat("a", 32)}, records: map[string]*cfRecord{}}
}

func (f *fakeCF) handler(t *testing.T) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.requests = append(f.requests, r.Method+" "+r.URL.Path+"?"+r.URL.RawQuery)
		reply := func(status int, success bool, result any, errMsg string) {
			env := map[string]any{"success": success, "result": result, "errors": []any{}}
			if errMsg != "" {
				env["errors"] = []map[string]any{{"code": 9109, "message": errMsg}}
			}
			w.WriteHeader(status)
			_ = json.NewEncoder(w).Encode(env)
		}
		if r.Header.Get("Authorization") != "Bearer "+testToken {
			reply(403, false, nil, "bad auth")
			return
		}
		path := strings.TrimPrefix(r.URL.Path, "/client/v4")
		if path == "/zones" {
			var result []map[string]string
			name := r.URL.Query().Get("name")
			for zone, id := range f.zones {
				if name == "" || name == zone {
					result = append(result, map[string]string{"id": id, "name": zone})
				}
			}
			reply(200, true, result, "")
			return
		}
		if f.failWith != "" {
			reply(400, false, nil, f.failWith)
			return
		}
		parts := strings.Split(strings.TrimPrefix(path, "/zones/"), "/")
		if len(parts) < 2 || parts[1] != "dns_records" {
			reply(404, false, nil, "no route")
			return
		}
		switch {
		case r.Method == http.MethodGet:
			var result []*cfRecord
			for _, rec := range f.records {
				if rec.Type == r.URL.Query().Get("type") && rec.Name == r.URL.Query().Get("name") {
					result = append(result, rec)
				}
			}
			reply(200, true, result, "")
		case r.Method == http.MethodPost:
			var rec cfRecord
			data, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(data, &rec)
			f.nextID++
			rec.ID = fmt.Sprint("rec", f.nextID)
			f.records[rec.ID] = &rec
			reply(200, true, rec, "")
		case r.Method == http.MethodPatch && len(parts) == 3:
			rec := f.records[parts[2]]
			if rec == nil {
				reply(404, false, nil, "missing")
				return
			}
			data, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(data, rec)
			reply(200, true, rec, "")
		default:
			reply(405, false, nil, "method")
		}
	})
}

func newTestCF(t *testing.T, f *fakeCF, cfg CloudflareConfig) *cloudflareClient {
	return newTestCFToken(t, f, testToken, cfg)
}

func newTestCFToken(t *testing.T, f *fakeCF, token string, cfg CloudflareConfig) *cloudflareClient {
	t.Helper()
	server := httptest.NewServer(f.handler(t))
	t.Cleanup(server.Close)
	if cfg.TTL == 0 {
		cfg.TTL = 1
	}
	return newCloudflareClient(server.URL+"/client/v4", server.Client(), token, cfg)
}

func TestCloudflareCreateUpdateSkip(t *testing.T) {
	f := newFakeCF()
	c := newTestCF(t, f, CloudflareConfig{TTL: 120})
	ip := netip.MustParseAddr("203.0.113.1")

	if got, err := c.Sync(t.Context(), "home.example.com", ip); err != nil || got != resultCreated {
		t.Fatalf("create: %q %v", got, err)
	}
	if got, err := c.Sync(t.Context(), "home.example.com", ip); err != nil || got != resultUnchanged {
		t.Fatalf("skip: %q %v", got, err)
	}
	before := len(f.requests)
	if got, err := c.Sync(t.Context(), "home.example.com", netip.MustParseAddr("203.0.113.2")); err != nil || got != resultUpdated {
		t.Fatalf("update: %q %v", got, err)
	}
	var rec *cfRecord
	for _, r := range f.records {
		rec = r
	}
	if len(f.records) != 1 || rec.Content != "203.0.113.2" || rec.TTL != 120 || rec.Type != "A" {
		t.Fatalf("unexpected records: %+v", f.records)
	}
	if !strings.HasPrefix(f.requests[len(f.requests)-1], "PATCH ") || len(f.requests) <= before {
		t.Fatalf("expected PATCH, got %v", f.requests)
	}
	// 仅 TTL 不同也要更新。
	c.ttl = 300
	if got, err := c.Sync(t.Context(), "home.example.com", netip.MustParseAddr("203.0.113.2")); err != nil || got != resultUpdated {
		t.Fatalf("ttl update: %q %v", got, err)
	}
	// 仅 proxied 不同也要更新。
	c.proxied, c.ttl = true, 1
	if got, err := c.Sync(t.Context(), "home.example.com", netip.MustParseAddr("203.0.113.2")); err != nil || got != resultUpdated {
		t.Fatalf("proxied update: %q %v", got, err)
	}
	if got, _ := c.Sync(t.Context(), "home.example.com", netip.MustParseAddr("203.0.113.2")); got != resultUnchanged {
		t.Fatalf("proxied record should be unchanged regardless of ttl, got %q", got)
	}
}

func TestCloudflareAAAA(t *testing.T) {
	f := newFakeCF()
	c := newTestCF(t, f, CloudflareConfig{})
	if got, err := c.Sync(t.Context(), "v6.example.com", netip.MustParseAddr("2001:db8::1")); err != nil || got != resultCreated {
		t.Fatalf("%q %v", got, err)
	}
	for _, rec := range f.records {
		if rec.Type != "AAAA" || rec.Content != "2001:db8::1" {
			t.Fatalf("bad record %+v", rec)
		}
	}
}

func TestCloudflareZoneAutoMatchAndCache(t *testing.T) {
	f := newFakeCF()
	c := newTestCF(t, f, CloudflareConfig{})
	ip := netip.MustParseAddr("203.0.113.1")
	if _, err := c.Sync(t.Context(), "a.b.home.example.com", ip); err != nil {
		t.Fatal(err)
	}
	var zoneQueries []string
	for _, r := range f.requests {
		if strings.HasPrefix(r, "GET /client/v4/zones?") {
			zoneQueries = append(zoneQueries, r)
		}
	}
	if len(zoneQueries) != 4 || !strings.Contains(zoneQueries[0], "name=a.b.home.example.com") ||
		!strings.Contains(zoneQueries[3], "name=example.com") {
		t.Fatalf("zone lookup should strip one label at a time: %v", zoneQueries)
	}
	f.requests = nil
	if _, err := c.Sync(t.Context(), "a.b.home.example.com", ip); err != nil {
		t.Fatal(err)
	}
	for _, r := range f.requests {
		if strings.Contains(r, "/zones?") {
			t.Fatalf("zone should be cached: %v", f.requests)
		}
	}
	if _, err := c.Sync(t.Context(), "host.other.org", ip); err == nil || !strings.Contains(err.Error(), "Zone") {
		t.Fatalf("unknown zone: %v", err)
	}
	if _, err := c.Sync(t.Context(), "*.example.com", ip); err != nil {
		t.Fatalf("wildcard: %v", err)
	}
}

func TestCloudflareExplicitZoneSkipsLookup(t *testing.T) {
	f := newFakeCF()
	zone := strings.Repeat("a", 32)
	c := newTestCF(t, f, CloudflareConfig{ZoneID: zone})
	if _, err := c.Sync(t.Context(), "anything.invalid-zone.test", netip.MustParseAddr("203.0.113.1")); err != nil {
		t.Fatal(err)
	}
	for _, r := range f.requests {
		if strings.Contains(r, "/zones?") {
			t.Fatalf("lookup performed with explicit zone: %v", f.requests)
		}
	}
}

func TestCloudflareErrorsDoNotLeakToken(t *testing.T) {
	f := newFakeCF()
	f.failWith = "token " + testToken + " rejected"
	c := newTestCF(t, f, CloudflareConfig{})
	_, err := c.Sync(t.Context(), "home.example.com", netip.MustParseAddr("203.0.113.1"))
	if err == nil || strings.Contains(err.Error(), testToken) {
		t.Fatalf("error must exist and hide token: %v", err)
	}
	if !strings.Contains(err.Error(), "9109") {
		t.Fatalf("API error code missing: %v", err)
	}

	// 鉴权失败（错误 Token）。
	bad := newTestCFToken(t, newFakeCF(), "wrong-token-value", CloudflareConfig{})
	_, err = bad.Sync(t.Context(), "home.example.com", netip.MustParseAddr("203.0.113.1"))
	if err == nil || strings.Contains(err.Error(), "wrong-token-value") {
		t.Fatalf("auth error: %v", err)
	}

	// 网络错误同样不含 Token。
	c2 := newCloudflareClient("http://127.0.0.1:1/client/v4", nil, testToken, CloudflareConfig{TTL: 1})
	_, err = c2.Sync(t.Context(), "home.example.com", netip.MustParseAddr("203.0.113.1"))
	if err == nil || strings.Contains(err.Error(), testToken) {
		t.Fatalf("network error: %v", err)
	}
}

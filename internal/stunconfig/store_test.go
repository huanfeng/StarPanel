package stunconfig

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
)

func TestListDefaultsToBuiltinAndPersists(t *testing.T) {
	path := filepath.Join(t.TempDir(), "stun.json")
	store, err := Open(path, []string{"default-tcp.example.org:3478"}, []string{"default-udp.example.org:3478"})
	if err != nil {
		t.Fatal(err)
	}
	initial := store.Snapshot()
	assertServers(t, initial.EffectiveTCPServers, "default-tcp.example.org:3478")
	assertServers(t, initial.EffectiveUDPServers, "default-udp.example.org:3478")
	saved, err := store.Set(Config{
		TCPServers: []string{" TCP.Example.COM.:03478 ", "", "tcp.example.com:3478", "second.example.com:80"},
	})
	if err != nil {
		t.Fatal(err)
	}
	assertServers(t, saved.TCPServers, "tcp.example.com:3478", "second.example.com:80")
	assertServers(t, saved.EffectiveTCPServers, "tcp.example.com:3478", "second.example.com:80")
	if saved.UDPServers != nil {
		t.Fatalf("empty UDP list should be nil, got %v", saved.UDPServers)
	}
	assertServers(t, store.Servers("udp"), "default-udp.example.org:3478")

	reloaded, err := Open(path, []string{"default-tcp.example.org:3478"}, []string{"default-udp.example.org:3478"})
	if err != nil {
		t.Fatal(err)
	}
	assertServers(t, reloaded.Servers("tcp"), "tcp.example.com:3478", "second.example.com:80")
	if _, err := reloaded.Set(Config{TCPServers: []string{" ", ""}}); err != nil {
		t.Fatal(err)
	}
	assertServers(t, reloaded.Servers("tcp"), "default-tcp.example.org:3478")
}

func TestListValidation(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "stun.json"), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, config := range []Config{
		{TCPServers: []string{"stun.example.org:0"}},
		{TCPServers: []string{"stun.example.org/path:3478"}},
		{TCPServers: []string{"0.0.0.0:3478"}},
		{UDPServers: []string{"stun.example.org:3478", "missing-port"}},
	} {
		if _, err := store.Set(config); err == nil {
			t.Errorf("accepted invalid settings: %+v", config)
		}
	}
}

func TestFetchReturnsLeadingEntriesWithoutSaving(t *testing.T) {
	path := filepath.Join(t.TempDir(), "stun.json")
	store, err := Open(path, []string{"default.example.org:80"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var requested []string
	store.transport = roundTripperFunc(func(req *http.Request) (*http.Response, error) {
		requested = append(requested, req.URL.String())
		var body strings.Builder
		for i := 1; i <= 40; i++ {
			fmt.Fprintf(&body, "stun%d.example.org:3478\n", i)
		}
		return textResponse(body.String()), nil
	})
	tcp, err := store.Fetch(t.Context(), "tcp", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(tcp) != importServers || tcp[0] != "stun1.example.org:3478" {
		t.Fatalf("fetched %v", tcp)
	}
	if _, err := store.Fetch(t.Context(), "udp", "", nil); err != nil {
		t.Fatal(err)
	}
	assertServers(t, requested, DefaultTCPFeedURL, DefaultUDPFeedURL)
	assertServers(t, store.Servers("tcp"), "default.example.org:80")
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("fetch wrote settings: %v", err)
	}
	if _, err := store.Fetch(t.Context(), "sctp", "", nil); !errors.Is(err, ErrProtocol) {
		t.Fatalf("fetch invalid protocol: %v", err)
	}
}

func TestFeedURLIsConfigurableAndCanBeTriedBeforeSaving(t *testing.T) {
	path := filepath.Join(t.TempDir(), "stun.json")
	store, err := Open(path, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	var requested []string
	store.transport = roundTripperFunc(func(req *http.Request) (*http.Response, error) {
		requested = append(requested, req.URL.String())
		return textResponse("stun.example.org:3478\n"), nil
	})
	const mirror = "https://mirror.example.com/valid_hosts_tcp.txt"
	// 未保存的地址可以先试用
	if _, err := store.Fetch(t.Context(), "tcp", " "+mirror+" ", nil); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"ftp://example.com/list.txt", "mirror.example.com/list.txt", "https://"} {
		if _, err := store.Fetch(t.Context(), "tcp", bad, nil); !errors.Is(err, ErrFeedURL) {
			t.Fatalf("fetch accepted %q: %v", bad, err)
		}
		if _, err := store.Set(Config{TCPFeedURL: bad}); !errors.Is(err, ErrFeedURL) {
			t.Fatalf("set accepted %q: %v", bad, err)
		}
	}
	// 保存后成为默认来源；与内置地址相同则存为空串，继续跟随内置默认值
	snapshot, err := store.Set(Config{TCPFeedURL: mirror, UDPFeedURL: DefaultUDPFeedURL})
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.TCPFeedURL != mirror || snapshot.UDPFeedURL != "" || snapshot.DefaultUDPFeedURL != DefaultUDPFeedURL {
		t.Fatalf("unexpected snapshot: %+v", snapshot)
	}
	if _, err := store.Fetch(t.Context(), "tcp", "", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Fetch(t.Context(), "udp", "", nil); err != nil {
		t.Fatal(err)
	}
	assertServers(t, requested, mirror, mirror, DefaultUDPFeedURL)
	reopened, err := Open(path, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := reopened.Snapshot().TCPFeedURL; got != mirror {
		t.Fatalf("feed URL not persisted: %q", got)
	}
}

func TestLegacySettingsMigrateToEffectiveList(t *testing.T) {
	dir := t.TempDir()
	cases := []struct {
		name    string
		file    string
		wantTCP []string
		wantUDP []string
	}{
		{"active selection wins", `{"version":1,"tcp_manual":"a.example.org:3478\nb.example.org:3478","udp_manual":"","tcp_active":["b.example.org:3478"],"udp_active":null,"tcp_feed_url":"","udp_feed_url":"","tcp_feed":{"url":"","servers":[]},"udp_feed":{"url":"","servers":[]},"tcp_diagnostic":null,"udp_diagnostic":["d.example.org:3478"]}`,
			[]string{"b.example.org:3478"}, []string{"default-udp.example.org:3478"}},
		{"manual then feed", `{"version":1,"tcp_manual":"m.example.org:3478","udp_manual":"","tcp_active":null,"udp_active":null,"tcp_feed_url":"https://mirror.example.com/tcp.txt","udp_feed_url":"","tcp_feed":{"url":"","servers":[]},"udp_feed":{"url":"https://example.org/x","servers":["f1.example.org:3478","f2.example.org:3478"]},"tcp_diagnostic":null,"udp_diagnostic":null}`,
			[]string{"m.example.org:3478"}, []string{"f1.example.org:3478", "f2.example.org:3478"}},
		{"builtin stays default", `{"version":1,"tcp_manual":"","udp_manual":"","tcp_active":["default-tcp.example.org:3478"],"udp_active":null,"tcp_feed_url":"","udp_feed_url":"","tcp_feed":{"url":"","servers":[]},"udp_feed":{"url":"","servers":[]},"tcp_diagnostic":null,"udp_diagnostic":null}`,
			[]string{"default-tcp.example.org:3478"}, []string{"default-udp.example.org:3478"}},
	}
	for i, tc := range cases {
		path := filepath.Join(dir, fmt.Sprintf("stun-%d.json", i))
		if err := os.WriteFile(path, []byte(tc.file), 0o600); err != nil {
			t.Fatal(err)
		}
		store, err := Open(path, []string{"default-tcp.example.org:3478"}, []string{"default-udp.example.org:3478"})
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		assertServers(t, store.Servers("tcp"), tc.wantTCP...)
		assertServers(t, store.Servers("udp"), tc.wantUDP...)
		data, _ := os.ReadFile(path)
		if !strings.Contains(string(data), `"version": 2`) {
			t.Fatalf("%s: not rewritten as version 2: %s", tc.name, data)
		}
		if i == 1 && (store.Snapshot().TCPFeedURL != "https://mirror.example.com/tcp.txt" || store.Snapshot().UDPFeedURL != "https://example.org/x") {
			t.Fatalf("legacy feed URLs lost: %+v", store.Snapshot().Config)
		}
		if i == 2 && store.Snapshot().TCPServers != nil {
			t.Fatalf("builtin list should migrate to empty, got %v", store.Snapshot().TCPServers)
		}
		if i == 0 {
			if d := store.Snapshot().UDPDiagnostic; d == nil || !slices.Equal(*d, []string{"d.example.org:3478"}) {
				t.Fatalf("diagnostic selection lost: %v", d)
			}
		}
	}
}

func TestDiagnosticSelectionsAreIndependentAndPersisted(t *testing.T) {
	path := filepath.Join(t.TempDir(), "stun.json")
	store, err := Open(path, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	selected := []string{"Diag2.example.org:3478", "diag1.example.org:3478"}
	if err := store.SetDiagnostic("tcp", &selected); err != nil {
		t.Fatal(err)
	}
	if err := store.SetDiagnostic("udp", &[]string{}); err != nil {
		t.Fatal(err)
	}
	changed, err := store.Set(Config{TCPServers: []string{"rule.example.org:3478"}})
	if err != nil {
		t.Fatal(err)
	}
	assertServers(t, changed.EffectiveTCPServers, "rule.example.org:3478")
	assertServers(t, *changed.TCPDiagnostic, "diag2.example.org:3478", "diag1.example.org:3478")

	reloaded, err := Open(path, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	persisted := reloaded.Snapshot()
	assertServers(t, *persisted.TCPDiagnostic, "diag2.example.org:3478", "diag1.example.org:3478")
	if persisted.UDPDiagnostic == nil || len(*persisted.UDPDiagnostic) != 0 {
		t.Fatalf("explicitly disabled UDP diagnostic lost: %v", persisted.UDPDiagnostic)
	}
	if err := reloaded.SetDiagnostic("tcp", nil); err != nil {
		t.Fatal(err)
	}
	if got := reloaded.Snapshot().TCPDiagnostic; got != nil {
		t.Fatalf("automatic TCP diagnostic should be nil: %v", got)
	}
}

func TestFeedRejectsRedirectAndOversizedResponse(t *testing.T) {
	var redirected atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		switch req.URL.Path {
		case "/redirect":
			http.Redirect(w, req, "/target", http.StatusFound)
		case "/target":
			redirected.Add(1)
			fmt.Fprintln(w, "stun.example.org:3478")
		case "/oversized":
			fmt.Fprint(w, "stun.example.org:3478\n"+strings.Repeat("x", maxFeedBytes))
		case "/html":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			fmt.Fprintln(w, "<html><p>See:")
			fmt.Fprintln(w, "stun.example.org:3478")
		}
	}))
	defer server.Close()
	for _, path := range []string{"/redirect", "/oversized", "/html"} {
		if _, err := fetchFeed(t.Context(), server.Client().Transport, server.URL+path); err == nil {
			t.Errorf("imported invalid response from %s", path)
		}
	}
	if redirected.Load() != 0 {
		t.Fatal("followed an HTTPS redirect")
	}
}

func TestParseFeedPreservesValidUniqueRecords(t *testing.T) {
	body := "\ufeff# comment\r\nSTUN.Example.org.:03478 # comment\r\n" +
		"stun.example.org:3478\ninvalid://anything:3478\n[2001:db8::1]:1234\n" +
		strings.Repeat("x", maxFeedLineBytes+1) + "\nsecond.example.org:19302\n"
	assertServers(t, parseFeed(body), "stun.example.org:3478", "[2001:db8::1]:1234", "second.example.org:19302")
	var large strings.Builder
	for i := range maxFeedServers + 10 {
		fmt.Fprintf(&large, "stun%d.example.org:3478\n", i)
	}
	if servers := parseFeed(large.String()); len(servers) != maxFeedServers {
		t.Fatalf("accepted %d servers, want %d", len(servers), maxFeedServers)
	}
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (fn roundTripperFunc) RoundTrip(req *http.Request) (*http.Response, error) { return fn(req) }

func textResponse(body string) *http.Response {
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}
}

func assertServers(t *testing.T, got []string, want ...string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

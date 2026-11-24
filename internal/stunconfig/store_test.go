package stunconfig

import (
	"context"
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

func TestSavedDefaultsAndImportedCandidates(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		requests.Add(1)
		switch req.URL.Path {
		case "/tcp":
			w.Header().Set("Content-Type", "text/plain")
			for i := 1; i <= 12; i++ {
				fmt.Fprintf(w, "tcp%d.example.org:3478\n", i)
			}
		case "/udp":
			fmt.Fprintln(w, "udp.example.org:3478")
		default:
			fmt.Fprintln(w, "no accepted addresses")
		}
	}))
	defer server.Close()
	path := filepath.Join(t.TempDir(), "stun.json")
	store, err := Open(path, []string{"default-tcp.example.org:3478"}, []string{"default-udp.example.org:3478"})
	if err != nil {
		t.Fatal(err)
	}
	store.transport = server.Client().Transport
	initial := store.Snapshot()
	assertServers(t, initial.EffectiveTCPServers, "default-tcp.example.org:3478")
	assertServers(t, initial.EffectiveUDPServers, "default-udp.example.org:3478")
	config := Config{
		TCPServers: []string{" TCP.Example.COM.:03478 ", "tcp.example.com:3478"},
		TCPFeedURL: server.URL + "/tcp", UDPFeedURL: server.URL + "/udp",
	}
	saved, err := store.Set(config)
	if err != nil {
		t.Fatal(err)
	}
	if requests.Load() != 0 {
		t.Fatal("saving configuration fetched the feed")
	}
	assertServers(t, saved.TCPServers, "tcp.example.com:3478")
	tcp, err := store.Refresh(t.Context(), "tcp")
	if err != nil {
		t.Fatal(err)
	}
	assertServers(t, tcp.EffectiveTCPServers, "tcp.example.com:3478")
	if len(tcp.TCPFeed.Servers) != 12 || tcp.TCPFeed.URL != config.TCPFeedURL || tcp.TCPFeed.UpdatedAt.IsZero() {
		t.Fatalf("TCP feed = %+v", tcp.TCPFeed)
	}
	if _, err := store.Refresh(t.Context(), "udp"); err != nil {
		t.Fatal(err)
	}
	assertServers(t, store.Servers("udp"), "udp.example.org:3478")

	config.TCPServers = nil
	config.TCPFeedURL = server.URL + "/invalid"
	if _, err := store.Set(config); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Refresh(t.Context(), "tcp"); err == nil {
		t.Fatal("imported a list without valid records")
	}
	reloaded, err := Open(path, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	persisted := reloaded.Snapshot()
	if persisted.TCPFeedURL != config.TCPFeedURL || persisted.TCPFeed.URL != tcp.TCPFeed.URL || !persisted.TCPFeed.UpdatedAt.Equal(tcp.TCPFeed.UpdatedAt) {
		t.Fatalf("failed refresh changed the cached feed: %+v", persisted)
	}
	assertServers(t, persisted.EffectiveTCPServers, tcp.TCPFeed.Servers[:8]...)
	assertServers(t, persisted.EffectiveUDPServers, "udp.example.org:3478")
	persisted.TCPFeed.Servers[0] = "changed.example.org:3478"
	assertServers(t, reloaded.Servers("tcp"), tcp.TCPFeed.Servers[:8]...)
}

func TestDefaultSourcesAndValidation(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "stun.json"), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	var requested []string
	store.transport = roundTripperFunc(func(req *http.Request) (*http.Response, error) {
		requested = append(requested, req.URL.String())
		return textResponse("stun.example.org:3478\n"), nil
	})
	view, err := store.Set(Config{TCPFeedURL: "https://github.com/pradt2/always-online-stun/blob/master/valid_hosts_tcp.txt"})
	if err != nil || view.TCPFeedURL != DefaultTCPFeedURL {
		t.Fatalf("settings = %+v, err = %v", view, err)
	}
	for _, protocol := range []string{"tcp", "udp"} {
		if _, err := store.Refresh(t.Context(), protocol); err != nil {
			t.Fatal(err)
		}
	}
	assertServers(t, requested, DefaultTCPFeedURL, DefaultUDPFeedURL)
	for _, config := range []Config{
		{TCPFeedURL: "http://example.org/stun.txt"},
		{TCPFeedURL: "https://user:secret@example.org/stun.txt"},
		{TCPFeedURL: "https://example.org:65536/stun.txt"},
		{TCPFeedURL: "https://example.org/stun.txt#fragment"},
		{TCPServers: []string{"stun.example.org:0"}},
		{TCPServers: []string{"stun.example.org/path:3478"}},
		{TCPServers: []string{"0.0.0.0:3478"}},
		{UDPManual: "stun.example.org:3478\n\nmissing-port"},
		{TCPActive: &[]string{"stun.example.org:0"}},
	} {
		if _, err := store.Set(config); err == nil {
			t.Errorf("accepted invalid settings: %+v", config)
		}
	}
	if _, err := store.Refresh(t.Context(), "sctp"); !errors.Is(err, ErrProtocol) {
		t.Fatalf("refresh invalid protocol: %v", err)
	}
}

func TestManualTextAndOrderedActiveSelections(t *testing.T) {
	path := filepath.Join(t.TempDir(), "stun.json")
	if err := os.WriteFile(path, []byte(`{"version":1,"tcp_servers":["legacy.example.org:3478"]}`), 0600); err != nil {
		t.Fatal(err)
	}
	builtins := []string{"builtin.example.org:3478"}
	store, err := Open(path, builtins, builtins)
	if err != nil {
		t.Fatal(err)
	}
	if initial := store.Snapshot(); initial.TCPManual != "legacy.example.org:3478" || initial.TCPActive != nil {
		t.Fatalf("legacy settings were not loaded in automatic mode: %+v", initial)
	}

	var manual strings.Builder
	manual.WriteString("  STUN.Example.ORG:03478  \r\n\r\n")
	for i := 1; i <= 32; i++ {
		fmt.Fprintf(&manual, "stun%d.example.org:3478\n", i)
	}
	selected := []string{"builtin.example.org:3478", "stun32.example.org:3478", "stun.example.org:3478"}
	cfg := Config{TCPManual: manual.String(), TCPActive: &selected, UDPActive: &[]string{}}
	saved, err := store.Set(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if saved.TCPManual != manual.String() || len(saved.TCPServers) != 33 {
		t.Fatalf("manual text was not preserved or parsed: %+v", saved)
	}
	assertServers(t, saved.BuiltinTCPServers, builtins...)
	want := slices.Clone(selected)
	(*saved.TCPActive)[0] = "snapshot-mutation.example.org:3478"
	selected[0] = "caller-mutation.example.org:3478"
	assertServers(t, store.Servers("tcp"), want...)
	if got := store.Servers("udp"); got == nil || len(got) != 0 {
		t.Fatalf("explicit disabled state returned %v", got)
	}

	store.transport = roundTripperFunc(func(*http.Request) (*http.Response, error) {
		return textResponse("refreshed.example.org:3478\n"), nil
	})
	if _, err = store.Refresh(t.Context(), "tcp"); err != nil {
		t.Fatal(err)
	}
	assertServers(t, store.Servers("tcp"), want...)
	reloaded, err := Open(path, builtins, builtins)
	if err != nil {
		t.Fatal(err)
	}
	persisted := reloaded.Snapshot()
	if persisted.TCPManual != manual.String() || persisted.UDPActive == nil || len(*persisted.UDPActive) != 0 {
		t.Fatalf("manual text or selection was not persisted: %+v", persisted)
	}
	assertServers(t, persisted.EffectiveTCPServers, want...)
	cfg.TCPActive = nil
	auto, err := reloaded.Set(cfg)
	if err != nil {
		t.Fatal(err)
	}
	assertServers(t, auto.EffectiveTCPServers, auto.TCPServers...)
	if len(auto.EffectiveTCPServers) != 33 {
		t.Fatalf("automatic manual list was capped at %d servers", len(auto.EffectiveTCPServers))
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
	changed, err := store.Set(Config{TCPManual: "rule.example.org:3478"})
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

func TestRefreshDoesNotSaveResultForReplacedSource(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "stun.json"), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	started, release := make(chan struct{}), make(chan struct{})
	store.transport = roundTripperFunc(func(req *http.Request) (*http.Response, error) {
		close(started)
		select {
		case <-release:
			return textResponse("stun.example.org:3478\n"), nil
		case <-req.Context().Done():
			return nil, req.Context().Err()
		}
	})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	finished := make(chan error, 1)
	go func() {
		_, err := store.Refresh(ctx, "tcp")
		finished <- err
	}()
	<-started
	if _, err := store.Set(Config{TCPFeedURL: "https://mirror.example.org/stun.txt"}); err != nil {
		t.Fatal(err)
	}
	close(release)
	if err := <-finished; err == nil {
		t.Fatal("saved a response from a superseded source")
	}
	if feed := store.Snapshot().TCPFeed; len(feed.Servers) != 0 {
		t.Fatalf("superseded feed was cached: %+v", feed)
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

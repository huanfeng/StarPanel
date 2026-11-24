package firewall

import (
	"context"
	"errors"
	"net/netip"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
)

const testID = "fedcba9876543210fedcba98"

func TestOpenReconcilesOwnedStaleRuleAndCloseRemovesExactRule(t *testing.T) {
	const comment = commentPrefix + testID
	stale := "-d 192.0.2.18/32 -p udp -m udp --dport 8888 -m comment --comment " + comment + " -j ACCEPT"
	listed := strings.Join([]string{
		"-P INPUT DROP",
		"-A INPUT " + strings.Replace(stale, comment, strconv.Quote(comment), 1),
		"-A INPUT " + strings.Replace(stale, comment, comment+"1234", 1),
		"-A INPUT " + strings.Replace(stale, "/32", "/24", 1),
		"-A INPUT " + strings.Replace(stale, " -j ACCEPT", " -j DROP", 1),
		"-A INPUT -m state --state ESTABLISHED -j ACCEPT",
	}, "\n")
	var calls []string
	var locked bool
	ops := operations{
		lock: func(id string) (func(), error) {
			if id != testID {
				t.Fatalf("wrong lock ID %q", id)
			}
			locked = true
			return func() { locked = false }, nil
		},
		run: func(_ context.Context, args ...string) (string, error) {
			if !locked {
				t.Fatal("command ran without the per-ID lock")
			}
			calls = append(calls, strings.Join(args, " "))
			if args[2] == "-S" {
				return listed, nil
			}
			return "", nil
		},
	}
	rule, err := open(context.Background(), ops, netip.MustParseAddrPort("192.0.2.22:9999"), "tcp", testID)
	if err != nil {
		t.Fatal(err)
	}
	if err := rule.Close(); err != nil {
		t.Fatal(err)
	}
	if err := rule.Close(); err != nil {
		t.Fatal(err)
	}
	if locked {
		t.Fatal("closing did not release the lock")
	}
	fresh := "-d 192.0.2.22/32 -p tcp -m tcp --dport 9999 -m comment --comment " + comment + " -j ACCEPT"
	want := []string{"-w 2 -S INPUT", "-w 2 -D INPUT " + stale, "-w 2 -I INPUT 1 " + fresh, "-w 2 -D INPUT " + fresh}
	if !slices.Equal(calls, want) {
		t.Fatalf("commands = %q, want %q", calls, want)
	}
}

func TestOpenCanceledInsertionCleansUpBeforeUnlock(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var calls []string
	var unlocked bool
	ops := operations{
		lock: func(string) (func(), error) { return func() { unlocked = true }, nil },
		run: func(ctx context.Context, args ...string) (string, error) {
			if unlocked || ctx.Err() != nil {
				t.Fatal("cleanup must run with the rule lock and an independent valid context")
			}
			calls = append(calls, args[2])
			if args[2] == "-I" {
				cancel()
				return "", context.Canceled
			}
			return "", nil
		},
	}
	rule, err := open(ctx, ops, netip.MustParseAddrPort("192.0.2.22:9999"), "udp", testID)
	if rule != nil || !errors.Is(err, context.Canceled) || !unlocked {
		t.Fatalf("canceled insertion returned rule %v, error %v, unlocked %v", rule, err, unlocked)
	}
	if !slices.Equal(calls, []string{"-S", "-I", "-D"}) {
		t.Fatalf("command sequence = %v", calls)
	}
}

func TestRejectsInvalidFirewallConfiguration(t *testing.T) {
	for _, config := range []struct {
		endpoint, protocol, id string
	}{
		{"0.0.0.0:9999", "tcp", testID},
		{"[::1]:9999", "tcp", testID},
		{"192.0.2.22:0", "tcp", testID},
		{"192.0.2.22:9999", "all", testID},
		{"192.0.2.22:9999", "tcp", "../" + testID},
	} {
		rule, err := Open(context.Background(), netip.MustParseAddrPort(config.endpoint), config.protocol, config.id)
		if rule != nil || err == nil {
			t.Fatalf("invalid configuration %#v returned rule %v and error %v", config, rule, err)
		}
	}
}

func TestNonLinuxReturnsUnsupported(t *testing.T) {
	if runtime.GOOS == "linux" {
		t.Skip("Linux supports the firewall feature")
	}
	rule, err := Open(context.Background(), netip.MustParseAddrPort("192.0.2.22:9999"), "tcp", testID)
	if rule != nil || err == nil || !strings.Contains(err.Error(), "requires Linux iptables") {
		t.Fatalf("unsupported platform returned rule %v and error %v", rule, err)
	}
}

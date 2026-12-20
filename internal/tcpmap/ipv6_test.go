package tcpmap

import (
	"context"
	"io"
	"net"
	"testing"
	"time"
)

func requireIPv6(t *testing.T) {
	t.Helper()
	l, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skip("IPv6 loopback unavailable:", err)
	}
	_ = l.Close()
}

func echoServer(t *testing.T) string {
	t.Helper()
	backend, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = backend.Close() })
	go func() {
		for {
			conn, err := backend.Accept()
			if err != nil {
				return
			}
			go func() { defer conn.Close(); _, _ = io.Copy(conn, conn) }()
		}
	}()
	return backend.Addr().String()
}

func roundTrip(t *testing.T, network, address string) {
	t.Helper()
	conn, err := net.DialTimeout(network, address, 2*time.Second)
	if err != nil {
		t.Fatalf("dial %s %s: %v", network, address, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 4)
	if _, err := io.ReadFull(conn, reply); err != nil || string(reply) != "ping" {
		t.Fatalf("%s via %s: %q %v", network, address, reply, err)
	}
}

// IPv6 入站转给只有 IPv4 的后端；双栈监听同一端口同时接收 IPv4 和 IPv6。
func TestForwardOnlyListensOnIPv6AndDualStack(t *testing.T) {
	requireIPv6(t)
	target := echoServer(t)
	v6, err := Start(t.Context(), Config{Listen: "[::1]:0", Target: target, Interval: time.Hour, ForwardOnly: true}, func(context.Context, Report) {})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(v6.Close)
	roundTrip(t, "tcp6", v6.Addr().String())

	dual, err := Start(t.Context(), Config{Listen: "[::]:0", Target: target, Interval: time.Hour, ForwardOnly: true, DualStack: true}, func(context.Context, Report) {})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(dual.Close)
	_, port, _ := net.SplitHostPort(dual.Addr().String())
	roundTrip(t, "tcp4", "127.0.0.1:"+port)
	roundTrip(t, "tcp6", "[::1]:"+port)

	only6, err := Start(t.Context(), Config{Listen: "[::]:0", Target: target, Interval: time.Hour, ForwardOnly: true}, func(context.Context, Report) {})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(only6.Close)
	_, port, _ = net.SplitHostPort(only6.Addr().String())
	if conn, err := net.DialTimeout("tcp4", "127.0.0.1:"+port, time.Second); err == nil {
		_ = conn.Close()
		t.Fatal("IPv6-only listener accepted IPv4")
	}
}

func TestListenNetwork(t *testing.T) {
	for _, tc := range []struct {
		listen string
		dual   bool
		want   string
	}{{"192.168.1.10:80", false, "tcp4"}, {"[::]:80", false, "tcp6"}, {"[::]:80", true, "tcp"}, {"[2001:db8::1]:80", false, "tcp6"}} {
		if got := ListenNetwork("tcp", tc.listen, tc.dual); got != tc.want {
			t.Errorf("ListenNetwork(%q, %v) = %s, want %s", tc.listen, tc.dual, got, tc.want)
		}
	}
}

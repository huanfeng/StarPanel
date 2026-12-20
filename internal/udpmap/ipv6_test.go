package udpmap

import (
	"net"
	"testing"
	"time"
)

func udpEcho(t *testing.T) *net.UDPConn {
	t.Helper()
	backend, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = backend.Close() })
	go func() {
		buffer := make([]byte, 2048)
		for {
			n, from, err := backend.ReadFromUDPAddrPort(buffer)
			if err != nil {
				return
			}
			_, _ = backend.WriteToUDPAddrPort(buffer[:n], from)
		}
	}()
	return backend
}

func udpRoundTrip(t *testing.T, network, address string) {
	t.Helper()
	conn, err := net.Dial(network, address)
	if err != nil {
		t.Fatalf("dial %s %s: %v", network, address, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 16)
	n, err := conn.Read(reply)
	if err != nil || string(reply[:n]) != "ping" {
		t.Fatalf("%s via %s: %q %v", network, address, reply[:n], err)
	}
}

func TestForwardOnlyUDPOverIPv6AndDualStack(t *testing.T) {
	if l, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback}); err != nil {
		t.Skip("IPv6 loopback unavailable:", err)
	} else {
		_ = l.Close()
	}
	target := udpEcho(t).LocalAddr().String()
	v6, err := Start(t.Context(), Config{Listen: "[::1]:0", Target: target, Interval: time.Hour, ForwardOnly: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(v6.Close)
	udpRoundTrip(t, "udp6", v6.Addr().String())

	dual, err := Start(t.Context(), Config{Listen: "[::]:0", Target: target, Interval: time.Hour, ForwardOnly: true, DualStack: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(dual.Close)
	_, port, _ := net.SplitHostPort(dual.Addr().String())
	// IPv4 客户端的回包要经 IPv6 套接字发回映射地址
	udpRoundTrip(t, "udp4", "127.0.0.1:"+port)
	udpRoundTrip(t, "udp6", "[::1]:"+port)
}

func TestSTUNModeStillRequiresConcreteIPv4(t *testing.T) {
	if _, err := Start(t.Context(), Config{Listen: "[::1]:0", Target: "127.0.0.1:9", Interval: time.Hour, Servers: []string{"stun.example.com:3478"}}, nil); err == nil {
		t.Fatal("STUN mapping accepted an IPv6 listener")
	}
}

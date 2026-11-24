package udpmap

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"easypanel/internal/stun"
)

func TestMappingUsesForwardingPortAndReportsChanges(t *testing.T) {
	observer := localUDP(t)
	backend := localUDP(t)
	observed := make(chan netip.AddrPort, 8)
	first := netip.MustParseAddrPort("198.51.100.10:50100")
	second := netip.MustParseAddrPort("198.51.100.11:50200")
	go func() {
		var packet [1024]byte
		mapped := first
		for {
			n, source, err := observer.ReadFromUDPAddrPort(packet[:])
			if err != nil {
				return
			}
			if response, ok := stun.BindingResponse(packet[:n], mapped); ok {
				observed <- source
				_, _ = observer.WriteToUDPAddrPort(response, source)
				mapped = second
			}
		}
	}()
	upstreamPeers := make(chan netip.AddrPort, 8)
	go echoUDP(backend, upstreamPeers)
	const key = "some-test-key-at-least-32-bytes-long"
	reports := make(chan Report, 8)
	mapper, err := Start(t.Context(), Config{
		Listen: "127.0.0.1:0", Target: backend.LocalAddr().String(),
		Servers: []string{observer.LocalAddr().String()}, Interval: time.Hour, VerifyKey: key,
	}, recordReports(reports))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(mapper.Close)
	address := mapper.Addr().(*net.UDPAddr).AddrPort()
	initial := next(t, reports)
	if initial.Error != "" || initial.Mapped != first || initial.Observer != observer.LocalAddr().String() || initial.Local != address.String() {
		t.Fatalf("initial mapping = %+v", initial)
	}
	if source := next(t, observed); source != address {
		t.Fatalf("STUN came from %v, forwarding listener is %v", source, address)
	}
	mapper.Check()
	updated := next(t, reports)
	if updated.Error != "" || updated.Mapped != second || updated.Local != address.String() || updated.Checked.Before(initial.Checked) {
		t.Fatalf("updated mapping = %+v, initial = %+v", updated, initial)
	}
	if source := next(t, observed); source != address {
		t.Fatalf("second STUN came from %v, forwarding listener is %v", source, address)
	}

	clientA, clientB := localUDP(t), localUDP(t)
	roundTrip(t, clientA, address, []byte("first client"))
	peerA := next(t, upstreamPeers)
	roundTrip(t, clientB, address, []byte("second client"))
	peerB := next(t, upstreamPeers)
	if peerA == peerB {
		t.Fatalf("two clients shared upstream peer %s", peerA)
	}
	roundTrip(t, clientA, address, []byte("first client again"))
	if peer := next(t, upstreamPeers); peer != peerA {
		t.Fatalf("existing client upstream peer changed from %s to %s", peerA, peer)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	if err := Probe(ctx, address, key); err != nil {
		t.Fatalf("authenticated probe: %v", err)
	}
	select {
	case peer := <-upstreamPeers:
		t.Fatalf("authenticated probe was forwarded from %s", peer)
	default:
	}
	wrongKey := []byte("another-test-key-at-least-32-bytes")
	packet, err := probeRequest(wrongKey, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	roundTrip(t, clientA, address, packet)
	if peer := next(t, upstreamPeers); peer != peerA {
		t.Fatalf("ordinary datagram was forwarded from %s, want %s", peer, peerA)
	}
}

func TestForwardOnlyWorksWithoutSTUN(t *testing.T) {
	backend := localUDP(t)
	backendPeers, activities := make(chan netip.AddrPort, 1), make(chan string, 1)
	go echoUDP(backend, backendPeers)
	reports := make(chan Report, 1)
	mapper, err := Start(t.Context(), Config{
		Listen: "127.0.0.1:0", Target: backend.LocalAddr().String(), Interval: time.Hour,
		ForwardOnly: true, Activity: func(message string) { activities <- message },
	}, recordReports(reports))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(mapper.Close)
	address := mapper.Addr().(*net.UDPAddr).AddrPort()
	status := next(t, reports)
	if status.Error != "" || status.Mapped.IsValid() || status.Observer != "" || status.Local != address.String() {
		t.Fatalf("forward-only report = %+v", status)
	}
	roundTrip(t, localUDP(t), address, []byte("forward only"))
	if activity := next(t, activities); activity == "" {
		t.Fatal("missing new UDP flow activity")
	}
}

func localUDP(t *testing.T) *net.UDPConn {
	t.Helper()
	address := netip.MustParseAddrPort("127.0.0.1:0")
	conn, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(address))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func echoUDP(conn *net.UDPConn, peers chan<- netip.AddrPort) {
	var packet [1024]byte
	for {
		n, source, err := conn.ReadFromUDPAddrPort(packet[:])
		if err != nil {
			return
		}
		select {
		case peers <- source:
		default:
		}
		_, _ = conn.WriteToUDPAddrPort(packet[:n], source)
	}
}

func recordReports(reports chan<- Report) func(context.Context, Report) {
	return func(ctx context.Context, report Report) {
		select {
		case reports <- report:
		case <-ctx.Done():
		}
	}
}

func roundTrip(t *testing.T, client *net.UDPConn, endpoint netip.AddrPort, payload []byte) {
	t.Helper()
	if err := client.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := client.WriteToUDPAddrPort(payload, endpoint); err != nil {
		t.Fatal(err)
	}
	var buffer [1024]byte
	n, from, err := client.ReadFromUDPAddrPort(buffer[:])
	if err != nil {
		t.Fatal(err)
	}
	if from != endpoint || !bytes.Equal(buffer[:n], payload) {
		t.Fatalf("received %q from %v, want %q from %v", buffer[:n], from, payload, endpoint)
	}
}

func next[T any](t *testing.T, values <-chan T) T {
	t.Helper()
	select {
	case value := <-values:
		return value
	case <-time.After(4 * time.Second):
		t.Fatal("timed out waiting for UDP mapping test event")
		var zero T
		return zero
	}
}

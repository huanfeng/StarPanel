package stun

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestBinding(t *testing.T) {
	transaction := [12]byte{1, 5, 9, 13}
	request := buildMessage(bindingRequest, 0, transaction)
	for _, address := range []string{"203.0.113.10:3478", "[2001:db8::15]:10443"} {
		from := netip.MustParseAddrPort(address)
		response, ok := BindingResponse(request, from)
		if !ok {
			t.Fatalf("binding for %v not accepted", from)
		}
		if mapped, ok := readBindingResponse(response, transaction); !ok || mapped != from {
			t.Errorf("got %v, %v; want %v", mapped, ok, from)
		}
		if _, ok := readBindingResponse(response, [12]byte{}); ok {
			t.Error("unrelated transaction accepted")
		}
		if _, ok := readBindingResponse(response[:len(response)-1], transaction); ok {
			t.Error("truncated response accepted")
		}
	}
}

func TestBindingWithFingerprint(t *testing.T) {
	request := buildMessage(bindingRequest, 8, [12]byte{1})
	addFingerprint(request)
	mapped := netip.MustParseAddrPort("203.0.113.10:3478")
	response, ok := BindingResponse(request, mapped)
	if !ok || len(response) != 40 || !validFingerprint(response) {
		t.Fatalf("invalid response to fingerprinted request: %x", response)
	}
	if endpoint, ok := readBindingResponse(response, [12]byte{1}); !ok || endpoint != mapped {
		t.Fatalf("reply mapped to %s (%t)", endpoint, ok)
	}
	request[len(request)-1] ^= 1
	if _, ok := BindingResponse(request, mapped); ok {
		t.Fatal("accepted a bad fingerprint")
	}
}

func TestProbeUsesSameSocketAndReportsDestinationDependentMappings(t *testing.T) {
	client := testSocket(t)
	first := testSTUN(t, client.LocalAddr().(*net.UDPAddr).AddrPort(), netip.MustParseAddrPort("203.0.113.10:5000"))
	second := testSTUN(t, client.LocalAddr().(*net.UDPAddr).AddrPort(), netip.MustParseAddrPort("203.0.113.10:5001"))
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	report := Probe(ctx, client, "udp4", []string{first, second})
	if report.Mapping != "varies-across-tested-destinations" || report.Filtering != "unknown" {
		t.Fatalf("unexpected report: %+v", report)
	}
	for _, sample := range report.Samples {
		if sample.Mapped == "" || sample.Error != "" {
			t.Fatalf("unexpected sample: %+v", sample)
		}
	}
}

func TestSilentSTUNDoesNotBlockOtherServers(t *testing.T) {
	client := testSocket(t)
	silent := testSocket(t)
	mapped := netip.MustParseAddrPort("203.0.113.10:5000")
	responsive := testSTUN(t, client.LocalAddr().(*net.UDPAddr).AddrPort(), mapped)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	report := Probe(ctx, client, "udp4", []string{silent.LocalAddr().String(), responsive})
	if missed := report.Samples[0]; missed.Mapped != "" || missed.Error == "" {
		t.Fatalf("silent server: %+v", missed)
	}
	if success := report.Samples[1]; success.Mapped != mapped.String() || success.Error != "" {
		t.Fatalf("responsive server: %+v", success)
	}
	if report.Mapping != "insufficient-data" {
		t.Fatalf("inferred mapping behavior from just one endpoint: %+v", report)
	}
}

func testSTUN(t *testing.T, client, mapped netip.AddrPort) string {
	t.Helper()
	conn := testSocket(t)
	finished := make(chan struct{})
	t.Cleanup(func() {
		_ = conn.Close()
		<-finished
	})
	go func() {
		defer close(finished)
		var packet [128]byte
		n, from, err := conn.ReadFromUDPAddrPort(packet[:])
		if err != nil {
			return
		}
		if from != client {
			t.Errorf("received from %v, want %v", from, client)
		}
		response, ok := BindingResponse(packet[:n], mapped)
		if !ok {
			t.Error("invalid binding request")
			return
		}
		if _, err := conn.WriteToUDPAddrPort(response, from); err != nil {
			t.Errorf("reply: %v", err)
		}
	}()
	return conn.LocalAddr().String()
}

func testSocket(t *testing.T) *net.UDPConn {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

package natpmp

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestLeaseRenewsAndReleasesSamePort(t *testing.T) {
	const localPort uint16 = 18080
	gateway := listenGateway(t)
	requests := make(chan gatewayRequest, 20)
	serveGateway(t, gateway, requests, func(request gatewayRequest) (port uint16, lifetime uint32, code uint16) {
		if request.lifetime != 0 {
			return localPort, 1, 0
		}
		return 0, 0, 0
	})
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	status := make(chan error, 12)
	lease, err := start(ctx, loopback, gateway.LocalAddr().(*net.UDPAddr).AddrPort(), "tcp", localPort, func(err error) {
		select {
		case status <- err:
		default:
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Close()
	for range 2 {
		request := nextRequest(t, ctx, requests)
		if request.opcode != mapTCP || request.internal != localPort ||
			request.suggested != localPort || request.lifetime != leaseSeconds {
			t.Fatalf("unexpected mapping request: %+v", request)
		}
		if err := nextStatus(t, ctx, status); err != nil {
			t.Fatalf("mapping result: %v", err)
		}
	}
	lease.Close()
	deleted := nextRequest(t, ctx, requests)
	if deleted.opcode != mapTCP || deleted.internal != localPort || deleted.suggested != 0 || deleted.lifetime != 0 {
		t.Fatalf("unexpected release: %+v", deleted)
	}
}

func TestLeaseReleasesAnUnexpectedGatewayPort(t *testing.T) {
	const localPort uint16 = 18080
	gateway := listenGateway(t)
	requests := make(chan gatewayRequest, 8)
	serveGateway(t, gateway, requests, func(request gatewayRequest) (port uint16, lifetime uint32, code uint16) {
		if request.lifetime != 0 {
			return localPort + 1, 100, 0
		}
		return 0, 0, 0
	})
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	status := make(chan error, 1)
	lease, err := start(ctx, loopback, gateway.LocalAddr().(*net.UDPAddr).AddrPort(), "udp", localPort, func(err error) {
		select {
		case status <- err:
		default:
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Close()
	request := nextRequest(t, ctx, requests)
	if request.opcode != mapUDP || request.internal != localPort || request.suggested != localPort || request.lifetime == 0 {
		t.Fatalf("unexpected mapping request: %+v", request)
	}
	deleted := nextRequest(t, ctx, requests)
	if deleted.opcode != mapUDP || deleted.internal != localPort || deleted.suggested != 0 || deleted.lifetime != 0 {
		t.Fatalf("unexpected release: %+v", deleted)
	}
	if err := nextStatus(t, ctx, status); err == nil || !strings.Contains(err.Error(), "assigned external port 18081") {
		t.Fatalf("unexpected mapped port accepted: %v", err)
	}
}

var loopback = netip.MustParseAddr("127.0.0.1")

type gatewayRequest struct {
	opcode    byte
	internal  uint16
	suggested uint16
	lifetime  uint32
}

func listenGateway(t *testing.T) *net.UDPConn {
	t.Helper()
	socket, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(loopback, 0)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = socket.Close() })
	return socket
}

func serveGateway(t *testing.T, socket *net.UDPConn, requests chan<- gatewayRequest, accept func(gatewayRequest) (uint16, uint32, uint16)) {
	t.Helper()
	done := make(chan struct{})
	t.Cleanup(func() {
		_ = socket.Close()
		<-done
	})
	go func() {
		defer close(done)
		var payload [16]byte
		for {
			n, remote, err := socket.ReadFromUDPAddrPort(payload[:])
			if err != nil {
				return
			}
			if n != 12 || payload[0] != 0 || payload[2] != 0 || payload[3] != 0 {
				t.Error("did not receive a NAT-PMP request")
				continue
			}
			request := gatewayRequest{
				opcode:    payload[1],
				internal:  binary.BigEndian.Uint16(payload[4:6]),
				suggested: binary.BigEndian.Uint16(payload[6:8]),
				lifetime:  binary.BigEndian.Uint32(payload[8:12]),
			}
			select {
			case requests <- request:
			default:
				t.Error("excessive gateway requests")
				return
			}
			external, lifetime, status := accept(request)
			var response [16]byte
			response[1] = responseBit + request.opcode
			binary.BigEndian.PutUint16(response[2:4], status)
			// An unsolicited reply for another internal port must be ignored.
			binary.BigEndian.PutUint16(response[8:10], request.internal+1)
			binary.BigEndian.PutUint16(response[10:12], external)
			binary.BigEndian.PutUint32(response[12:16], lifetime)
			_, _ = socket.WriteToUDPAddrPort(response[:], remote)
			binary.BigEndian.PutUint16(response[8:10], request.internal)
			_, _ = socket.WriteToUDPAddrPort(response[:], remote)
		}
	}()
}

func nextRequest(t *testing.T, ctx context.Context, requests <-chan gatewayRequest) gatewayRequest {
	t.Helper()
	select {
	case request := <-requests:
		return request
	case <-ctx.Done():
		t.Fatal("gateway did not receive the expected request")
		return gatewayRequest{}
	}
}

func nextStatus(t *testing.T, ctx context.Context, statuses <-chan error) error {
	t.Helper()
	select {
	case err := <-statuses:
		return err
	case <-ctx.Done():
		t.Fatal("NAT-PMP worker did not report the expected status")
		return nil
	}
}

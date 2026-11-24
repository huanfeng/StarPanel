package stun

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"
)

// ProbeTCP makes a fresh direct TCP connection to each STUN server. Local
// ports normally differ, so the report leaves the NAT mapping type unknown.
func ProbeTCP(ctx context.Context, network string, servers []string) Report {
	report := Report{
		Mapping: "insufficient-data", Filtering: "unknown", Samples: make([]Sample, len(servers)),
	}
	probeEach(report.Samples, servers, func(_ int, sample *Sample) {
		if err := probeTCPServer(ctx, network, sample); err != nil {
			sample.Error = err.Error()
		}
	})
	return report
}

func probeTCPServer(parent context.Context, network string, sample *Sample) error {
	ctx, cancel := context.WithTimeout(parent, 4*time.Second)
	defer cancel()
	dialer := net.Dialer{}
	conn, err := dialer.DialContext(ctx, network, sample.Server)
	if err != nil {
		return err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	sample.Local, sample.Endpoint = conn.LocalAddr().String(), conn.RemoteAddr().String()
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return err
	}
	mapped, err := ExchangeTCP(conn)
	if err == nil {
		sample.Mapped = mapped.String()
	}
	return err
}

// ExchangeTCP sends one Binding request on an already connected TCP socket.
func ExchangeTCP(conn net.Conn) (netip.AddrPort, error) {
	var transaction [12]byte
	if _, err := rand.Read(transaction[:]); err != nil {
		return netip.AddrPort{}, err
	}
	if _, err := conn.Write(buildMessage(bindingRequest, 0, transaction)); err != nil {
		return netip.AddrPort{}, err
	}
	packet, err := readTCPMessage(conn)
	if err != nil {
		return netip.AddrPort{}, err
	}
	if mapped, ok := readBindingResponse(packet, transaction); ok {
		return mapped, nil
	}
	return netip.AddrPort{}, errors.New("invalid TCP STUN Binding response")
}

func readTCPMessage(reader io.Reader) ([]byte, error) {
	var header [headerSize]byte
	if _, err := io.ReadFull(reader, header[:]); err != nil {
		return nil, err
	}
	length := int(binary.BigEndian.Uint16(header[2:]))
	if length%4 != 0 || length > 2048-headerSize || binary.BigEndian.Uint32(header[4:]) != magicCookie {
		return nil, errors.New("invalid TCP STUN header")
	}
	packet := make([]byte, headerSize+length)
	copy(packet, header[:])
	_, err := io.ReadFull(reader, packet[headerSize:])
	return packet, err
}

// ServeTCP answers unauthenticated Binding requests on a self-hosted observer.
// A client uses one short-lived connection per observation.
func ServeTCP(ctx context.Context, listener net.Listener) error {
	stop := context.AfterFunc(ctx, func() { _ = listener.Close() })
	defer stop()
	var workers sync.WaitGroup
	defer workers.Wait()
	slots := make(chan struct{}, 64)
	for {
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		select {
		case slots <- struct{}{}:
			workers.Go(func() {
				defer func() { <-slots }()
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
				packet, err := readTCPMessage(conn)
				if err != nil {
					return
				}
				from := conn.RemoteAddr().(*net.TCPAddr).AddrPort()
				if reply, ok := BindingResponse(packet, from); ok {
					_, _ = conn.Write(reply)
				}
			})
		default:
			_ = conn.Close()
		}
	}
}

package natpmp

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"
)

const (
	gatewayPort  = 5351
	mapUDP       = 1
	mapTCP       = 2
	responseBit  = 128
	leaseSeconds = 120
	retryDelay   = 5 * time.Second
	maxRenewal   = 15 * time.Second
)

// Lease maintains one gateway mapping until Close or context cancellation.
type Lease struct {
	cancel context.CancelFunc
	done   chan struct{}
}

// Start requests an external port matching the listener's local port. The
// source address must be the listener IPv4 address. report, when supplied, is
// called after each attempt and must not call Close or block on shutdown.
func Start(ctx context.Context, sourceIP, gateway netip.Addr, protocol string, localPort uint16, report func(error)) (*Lease, error) {
	return start(ctx, sourceIP, netip.AddrPortFrom(gateway, gatewayPort), protocol, localPort, report)
}

func start(ctx context.Context, sourceIP netip.Addr, gateway netip.AddrPort, protocol string, localPort uint16, report func(error)) (*Lease, error) {
	var opcode byte
	switch strings.ToLower(protocol) {
	case "tcp", "tcp4":
		opcode = mapTCP
	case "udp", "udp4":
		opcode = mapUDP
	default:
		return nil, errors.New("NAT-PMP protocol must be TCP or UDP")
	}
	if !usableIPv4(sourceIP) || !usableIPv4(gateway.Addr()) || gateway.Port() == 0 || localPort == 0 {
		return nil, errors.New("NAT-PMP requires a concrete IPv4 source, a gateway and a nonzero local port")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	lease := &Lease{cancel: cancel, done: make(chan struct{})}
	mapping := client{source: sourceIP, gateway: gateway, opcode: opcode, port: localPort}
	go func() {
		defer close(lease.done)
		mapping.maintain(ctx, report)
	}()
	return lease, nil
}

func usableIPv4(address netip.Addr) bool {
	return address.Is4() && (address.IsGlobalUnicast() || address.IsLoopback() || address.IsLinkLocalUnicast())
}

// Close stops renewal and waits for a bounded attempt to release the lease.
func (l *Lease) Close() {
	l.cancel()
	<-l.done
}

type client struct {
	source  netip.Addr
	gateway netip.AddrPort
	opcode  byte
	port    uint16
}

type reply struct {
	port     uint16
	lifetime uint32
}

func (c client) maintain(ctx context.Context, report func(error)) {
	var allocated bool
	defer func() {
		if allocated {
			_ = c.release()
		}
	}()
	for ctx.Err() == nil {
		next := retryDelay
		granted, err := c.exchange(ctx, c.port, leaseSeconds)
		if err == nil {
			switch {
			case granted.lifetime == 0:
				err = errors.New("NAT-PMP gateway granted zero lease duration")
			case granted.port != c.port:
				allocated = true
				err = fmt.Errorf("NAT-PMP gateway assigned external port %d, but this rule needs %d", granted.port, c.port)
				if releaseErr := c.release(); releaseErr != nil {
					err = errors.Join(err, releaseErr)
				} else {
					allocated = false
				}
			default:
				allocated = true
				next = min(time.Duration(granted.lifetime)*time.Second/2, maxRenewal)
			}
		}
		if ctx.Err() != nil {
			return
		}
		if report != nil {
			report(err)
		}
		timer := time.NewTimer(next)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

func (c client) release() error {
	ctx, cancel := context.WithTimeout(context.Background(), 1200*time.Millisecond)
	defer cancel()
	confirmed, err := c.exchange(ctx, 0, 0)
	if err != nil {
		return fmt.Errorf("release NAT-PMP mapping: %w", err)
	}
	if confirmed.port != 0 || confirmed.lifetime != 0 {
		return errors.New("gateway did not acknowledge NAT-PMP release")
	}
	return nil
}

// Serialize mapping requests to a gateway even when several rules renew.
var gatewayLocks = struct {
	sync.Mutex
	byAddress map[netip.AddrPort]*gatewayLock
}{byAddress: make(map[netip.AddrPort]*gatewayLock)}

type gatewayLock struct {
	busy chan struct{}
	refs int
}

func (c client) exchange(ctx context.Context, suggestedPort uint16, lifetime uint32) (reply, error) {
	gatewayLocks.Lock()
	lock := gatewayLocks.byAddress[c.gateway]
	if lock == nil {
		lock = &gatewayLock{busy: make(chan struct{}, 1)}
		gatewayLocks.byAddress[c.gateway] = lock
	}
	lock.refs++
	gatewayLocks.Unlock()
	defer func() {
		gatewayLocks.Lock()
		lock.refs--
		if lock.refs == 0 {
			delete(gatewayLocks.byAddress, c.gateway)
		}
		gatewayLocks.Unlock()
	}()
	select {
	case lock.busy <- struct{}{}:
		defer func() { <-lock.busy }()
	case <-ctx.Done():
		return reply{}, ctx.Err()
	}
	return c.exchangeLocked(ctx, suggestedPort, lifetime)
}

func (c client) exchangeLocked(ctx context.Context, suggestedPort uint16, lifetime uint32) (reply, error) {
	dialer := net.Dialer{LocalAddr: net.UDPAddrFromAddrPort(netip.AddrPortFrom(c.source, 0))}
	conn, err := dialer.DialContext(ctx, "udp4", c.gateway.String())
	if err != nil {
		return reply{}, fmt.Errorf("connect to NAT-PMP gateway: %w", err)
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	var request [12]byte
	request[1] = c.opcode
	binary.BigEndian.PutUint16(request[4:6], c.port)
	binary.BigEndian.PutUint16(request[6:8], suggestedPort)
	binary.BigEndian.PutUint32(request[8:12], lifetime)

	var buffer [64]byte
	for wait := 250 * time.Millisecond; wait <= 2*time.Second; wait *= 2 {
		deadline := time.Now().Add(wait)
		if bound, ok := ctx.Deadline(); ok && bound.Before(deadline) {
			deadline = bound
		}
		if err := conn.SetDeadline(deadline); err != nil {
			return reply{}, err
		}
		if _, err := conn.Write(request[:]); err != nil {
			if ctx.Err() != nil {
				return reply{}, ctx.Err()
			}
			return reply{}, fmt.Errorf("send NAT-PMP request: %w", err)
		}
		for {
			n, err := conn.Read(buffer[:])
			if err != nil {
				if ctx.Err() != nil {
					return reply{}, ctx.Err()
				}
				if timeout, ok := err.(net.Error); ok && timeout.Timeout() {
					break
				}
				return reply{}, fmt.Errorf("read NAT-PMP response: %w", err)
			}
			// A connected UDP socket only accepts the configured gateway.
			if n != 16 || buffer[0] != 0 || buffer[1] != responseBit+c.opcode ||
				binary.BigEndian.Uint16(buffer[8:10]) != c.port {
				continue
			}
			if code := binary.BigEndian.Uint16(buffer[2:4]); code != 0 {
				return reply{}, gatewayError(code)
			}
			return reply{
				port:     binary.BigEndian.Uint16(buffer[10:12]),
				lifetime: binary.BigEndian.Uint32(buffer[12:16]),
			}, nil
		}
	}
	return reply{}, errors.New("NAT-PMP gateway did not respond")
}

func gatewayError(code uint16) error {
	switch code {
	case 1:
		return errors.New("NAT-PMP gateway does not support version 0")
	case 2:
		return errors.New("NAT-PMP gateway did not authorize this mapping")
	case 3:
		return errors.New("NAT-PMP gateway reported a network failure")
	case 4:
		return errors.New("NAT-PMP gateway has no free mapping resources")
	case 5:
		return errors.New("NAT-PMP gateway does not support this protocol opcode")
	default:
		return fmt.Errorf("NAT-PMP gateway returned error %d", code)
	}
}

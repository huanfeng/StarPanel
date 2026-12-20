package stun

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"time"
)

const (
	headerSize     = 20
	magicCookie    = 0x2112a442
	bindingRequest = 0x0001
	bindingSuccess = 0x0101
	xorMapped      = 0x0020
	fingerprint    = 0x8028
	fingerprintXOR = 0x5354554e
)

// DefaultServers 是默认的 UDP STUN 列表（2026-12 在国内宽带实测，每台 3/3 成功）：
// 国内低延迟节点在前（规则按列表顺序采用结果），其后是境外稳定节点作备份。
// 网上流传的 miwifi、qq、hitv、cdnbye、douyu 等国内节点实测已不可用；Google 在国内多数网络不可达，不放入默认。
const DefaultServers = "turn.cloud-rtc.com:3478,stun.chat.bilibili.com:3478,stun.cloudflare.com:3478,global.stun.twilio.com:3478,stun.nextcloud.com:443,stun.freeswitch.org:3478"

type Sample struct {
	Server         string `json:"server"`
	Endpoint       string `json:"server_endpoint,omitempty"`
	EndpointRegion string `json:"server_region,omitempty"`
	Local          string `json:"local_endpoint,omitempty"`
	Mapped         string `json:"mapped_endpoint,omitempty"`
	Region         string `json:"mapped_region,omitempty"`
	Error          string `json:"error,omitempty"`
}

type Report struct {
	Local     string   `json:"local_endpoint"`
	Mapping   string   `json:"mapping"`
	Filtering string   `json:"filtering"`
	Samples   []Sample `json:"samples"`
}

type bindingQuery struct {
	sample int
	remote netip.AddrPort
}

// Probe uses one socket for all servers, so differences are not caused by local
// source-port changes. Ordinary STUN Binding does not measure NAT filtering.
func Probe(ctx context.Context, conn *net.UDPConn, network string, servers []string) Report {
	report := Report{
		Local: conn.LocalAddr().String(), Mapping: "insufficient-data", Filtering: "unknown",
		Samples: make([]Sample, len(servers)),
	}
	resolved := make([]netip.AddrPort, len(servers))
	probeEach(report.Samples, servers, func(i int, sample *Sample) {
		remote, err := Resolve(ctx, network, sample.Server)
		if err != nil {
			sample.Error = err.Error()
			return
		}
		resolved[i] = remote
		sample.Endpoint = remote.String()
	})

	pending := make(map[[12]byte]bindingQuery)
	for i, remote := range resolved {
		if !remote.IsValid() {
			continue
		}
		var transaction [12]byte
		if _, err := rand.Read(transaction[:]); err != nil {
			report.Samples[i].Error = err.Error()
			continue
		}
		pending[transaction] = bindingQuery{sample: i, remote: remote}
	}
	if len(pending) > 0 {
		runBindings(ctx, conn, report.Samples, pending)
	}

	targets := make(map[string]struct{})
	mappings := make(map[string]struct{})
	for _, sample := range report.Samples {
		if sample.Mapped != "" {
			targets[sample.Endpoint] = struct{}{}
			mappings[sample.Mapped] = struct{}{}
		}
	}
	switch {
	case len(targets) >= 2 && len(mappings) == 1:
		report.Mapping = "same-across-tested-destinations"
	case len(targets) >= 2 && len(mappings) > 1:
		report.Mapping = "varies-across-tested-destinations"
	}
	return report
}

func probeEach(samples []Sample, servers []string, probe func(int, *Sample)) {
	var workers sync.WaitGroup
	count := min(16, len(servers))
	for worker := range count {
		workers.Go(func() {
			for i := worker; i < len(servers); i += count {
				samples[i].Server = servers[i]
				probe(i, &samples[i])
			}
		})
	}
	workers.Wait()
}

func Resolve(ctx context.Context, network, address string) (netip.AddrPort, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return netip.AddrPort{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	resolverNetwork := "ip4"
	if network == "udp6" {
		resolverNetwork = "ip6"
	}
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, resolverNetwork, host)
	if err != nil {
		return netip.AddrPort{}, err
	}
	if len(addrs) == 0 {
		return netip.AddrPort{}, fmt.Errorf("no %s address for %s", resolverNetwork, host)
	}
	return netip.ParseAddrPort(net.JoinHostPort(addrs[0].Unmap().String(), port))
}

func runBindings(ctx context.Context, conn *net.UDPConn, samples []Sample, pending map[[12]byte]bindingQuery) {
	defer conn.SetReadDeadline(time.Time{})
	var failure error
	for _, interval := range []time.Duration{400 * time.Millisecond, 800 * time.Millisecond, 1600 * time.Millisecond} {
		if len(pending) == 0 || ctx.Err() != nil {
			break
		}
		for transaction, query := range pending {
			if ctx.Err() != nil {
				break
			}
			request := buildMessage(bindingRequest, 0, transaction)
			if _, err := conn.WriteToUDPAddrPort(request, query.remote); err != nil {
				samples[query.sample].Error = err.Error()
				delete(pending, transaction)
			}
		}
		deadline := time.Now().Add(interval)
		if limit, ok := ctx.Deadline(); ok && limit.Before(deadline) {
			deadline = limit
		}
		failure = receiveBindings(conn, samples, pending, deadline)
		if failure != nil {
			break
		}
	}
	if failure == nil {
		failure = ctx.Err()
	}
	for _, query := range pending {
		sample := &samples[query.sample]
		if failure != nil {
			sample.Error = failure.Error()
		} else {
			sample.Error = fmt.Sprintf("STUN %s: binding response timed out", query.remote)
		}
	}
}

func receiveBindings(conn *net.UDPConn, samples []Sample, pending map[[12]byte]bindingQuery, deadline time.Time) error {
	if err := conn.SetReadDeadline(deadline); err != nil {
		return err
	}
	var buffer [2048]byte
	for len(pending) > 0 {
		n, from, err := conn.ReadFromUDPAddrPort(buffer[:])
		if timeout, ok := err.(net.Error); ok && timeout.Timeout() {
			return nil
		}
		// An ICMP error on a shared socket does not identify a pending reply.
		if errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ECONNRESET) {
			continue
		}
		if err != nil {
			return err
		}
		if n < headerSize {
			continue
		}
		transaction := [12]byte(buffer[8:20])
		query, found := pending[transaction]
		if !found || netip.AddrPortFrom(from.Addr().Unmap(), from.Port()) != query.remote {
			continue
		}
		if mapped, ok := readBindingResponse(buffer[:n], transaction); ok {
			samples[query.sample].Mapped = mapped.String()
			delete(pending, transaction)
		}
	}
	return nil
}

func buildMessage(kind, bodySize uint16, transaction [12]byte) []byte {
	out := make([]byte, headerSize+int(bodySize))
	binary.BigEndian.PutUint16(out, kind)
	binary.BigEndian.PutUint16(out[2:], bodySize)
	binary.BigEndian.PutUint32(out[4:], magicCookie)
	copy(out[8:], transaction[:])
	return out
}

// NewBindingRequest returns a Binding datagram and its transaction identifier.
func NewBindingRequest() ([]byte, [12]byte, error) {
	var transaction [12]byte
	if _, err := rand.Read(transaction[:]); err != nil {
		return nil, transaction, err
	}
	return buildMessage(bindingRequest, 0, transaction), transaction, nil
}

// ReadBindingResponse parses a Binding response matching a pending request.
func ReadBindingResponse(packet []byte, transaction [12]byte) (netip.AddrPort, bool) {
	return readBindingResponse(packet, transaction)
}

func validHeader(packet []byte, kind uint16) bool {
	return len(packet) >= headerSize && len(packet)%4 == 0 &&
		binary.BigEndian.Uint16(packet) == kind &&
		int(binary.BigEndian.Uint16(packet[2:])) == len(packet)-headerSize &&
		binary.BigEndian.Uint32(packet[4:]) == magicCookie
}

func readBindingResponse(packet []byte, transaction [12]byte) (netip.AddrPort, bool) {
	if !validHeader(packet, bindingSuccess) || [12]byte(packet[8:20]) != transaction {
		return netip.AddrPort{}, false
	}
	var result netip.AddrPort
	for body := packet[headerSize:]; len(body) > 0; {
		kind := binary.BigEndian.Uint16(body)
		size := int(binary.BigEndian.Uint16(body[2:]))
		padded := (size + 3) &^ 3
		if len(body) < 4+padded {
			return netip.AddrPort{}, false
		}
		if kind == xorMapped && !result.IsValid() {
			result = decodeEndpoint(body[4:4+size], packet[4:20])
		}
		if kind == fingerprint && (size != 4 || len(body) != 8 || !validFingerprint(packet)) {
			return netip.AddrPort{}, false
		}
		body = body[4+padded:]
	}
	return result, result.IsValid()
}

func decodeEndpoint(value, mask []byte) netip.AddrPort {
	if len(value) < 4 || value[0] != 0 {
		return netip.AddrPort{}
	}
	switch value[1] {
	case 1:
		if len(value) != 8 {
			return netip.AddrPort{}
		}
	case 2:
		if len(value) != 20 {
			return netip.AddrPort{}
		}
	default:
		return netip.AddrPort{}
	}
	port := binary.BigEndian.Uint16(value[2:]) ^ uint16(magicCookie>>16)
	if port == 0 {
		return netip.AddrPort{}
	}
	var address [16]byte
	for i, b := range value[4:] {
		address[i] = b ^ mask[i]
	}
	ip, _ := netip.AddrFromSlice(address[:len(value)-4])
	return netip.AddrPortFrom(ip.Unmap(), port)
}

// BindingResponse handles unauthenticated RFC 8489 Binding requests, including
// those that supply an optional FINGERPRINT. It does not provide TURN or ICE.
func BindingResponse(packet []byte, from netip.AddrPort) ([]byte, bool) {
	if !validHeader(packet, bindingRequest) || !from.IsValid() || from.Port() == 0 {
		return nil, false
	}
	withFingerprint := false
	for body := packet[headerSize:]; len(body) > 0; {
		kind := binary.BigEndian.Uint16(body)
		size := int(binary.BigEndian.Uint16(body[2:]))
		padded := (size + 3) &^ 3
		if kind < 0x8000 || len(body) < 4+padded {
			return nil, false
		}
		if kind == fingerprint {
			if size != 4 || len(body) != 8 || !validFingerprint(packet) {
				return nil, false
			}
			withFingerprint = true
		}
		body = body[4+padded:]
	}
	ip := from.Addr().Unmap()
	family := byte(2)
	if ip.Is4() {
		family = 1
	}
	address := ip.AsSlice()
	bodySize := 8 + len(address)
	if withFingerprint {
		bodySize += 8
	}
	out := buildMessage(bindingSuccess, uint16(bodySize), [12]byte(packet[8:20]))
	binary.BigEndian.PutUint16(out[20:], xorMapped)
	binary.BigEndian.PutUint16(out[22:], uint16(4+len(address)))
	out[25] = family
	binary.BigEndian.PutUint16(out[26:], from.Port()^uint16(magicCookie>>16))
	for i, b := range address {
		out[28+i] = b ^ out[4+i]
	}
	if withFingerprint {
		addFingerprint(out)
	}
	return out, true
}

func validFingerprint(packet []byte) bool {
	return binary.BigEndian.Uint32(packet[len(packet)-4:]) == crc32.ChecksumIEEE(packet[:len(packet)-8])^fingerprintXOR
}

func addFingerprint(packet []byte) {
	tag := packet[len(packet)-8:]
	binary.BigEndian.PutUint16(tag, fingerprint)
	binary.BigEndian.PutUint16(tag[2:], 4)
	binary.BigEndian.PutUint32(tag[4:], crc32.ChecksumIEEE(packet[:len(packet)-8])^fingerprintXOR)
}

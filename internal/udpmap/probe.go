package udpmap

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"time"
)

const (
	probeMagic        = "CCNTUDP1"
	probeHeaderSize   = len(probeMagic) + 16 + 8
	probePacketSize   = probeHeaderSize + sha256.Size
	probeRequestTag   = "nat-traverse UDP probe request v1"
	probeResponseTag  = "nat-traverse UDP probe response v1"
	probeTimestampTTL = 30 * time.Second
)

// Probe checks ingress from the verifier's network. It identifies a UDP
// forwarder with the shared key and leaves the configured backend untouched.
func Probe(ctx context.Context, endpoint netip.AddrPort, key string) error {
	if !endpoint.Addr().Is4() || endpoint.Addr().IsUnspecified() || endpoint.Port() == 0 || len(key) < 32 {
		return errors.New("invalid UDP probe endpoint or verification key")
	}
	packet, err := probeRequest([]byte(key), time.Now())
	if err != nil {
		return err
	}
	expected := probeResponse([]byte(key), packet)
	conn, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(endpoint))
	if err != nil {
		return err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	var buffer [probePacketSize + 1]byte
	for _, wait := range []time.Duration{400 * time.Millisecond, 850 * time.Millisecond, 1500 * time.Millisecond} {
		if err := ctx.Err(); err != nil {
			return err
		}
		deadline := time.Now().Add(wait)
		if limit, ok := ctx.Deadline(); ok && limit.Before(deadline) {
			deadline = limit
		}
		if err := conn.SetDeadline(deadline); err != nil {
			return err
		}
		if _, err := conn.Write(packet); err != nil {
			return err
		}
		for {
			n, err := conn.Read(buffer[:])
			if err != nil {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				if timeout, ok := err.(net.Error); ok && timeout.Timeout() {
					break
				}
				return err
			}
			if hmac.Equal(expected, buffer[:n]) {
				return nil
			}
		}
	}
	return errors.New("authenticated UDP probe timed out")
}

func probeRequest(key []byte, now time.Time) ([]byte, error) {
	packet := make([]byte, probePacketSize)
	copy(packet, probeMagic)
	if _, err := rand.Read(packet[len(probeMagic) : len(probeMagic)+16]); err != nil {
		return nil, err
	}
	binary.BigEndian.PutUint64(packet[probeHeaderSize-8:probeHeaderSize], uint64(now.Unix()))
	copy(packet[probeHeaderSize:], signProbe(key, probeRequestTag, packet[:probeHeaderSize]))
	return packet, nil
}

func validProbeRequest(key, packet []byte, now time.Time) bool {
	if len(packet) != probePacketSize || !bytes.HasPrefix(packet, []byte(probeMagic)) {
		return false
	}
	stamp := int64(binary.BigEndian.Uint64(packet[probeHeaderSize-8 : probeHeaderSize]))
	if stamp < now.Add(-probeTimestampTTL).Unix() || stamp > now.Add(probeTimestampTTL).Unix() {
		return false
	}
	return hmac.Equal(signProbe(key, probeRequestTag, packet[:probeHeaderSize]), packet[probeHeaderSize:])
}

func probeResponse(key, request []byte) []byte {
	response := make([]byte, probePacketSize)
	copy(response, request[:probeHeaderSize])
	copy(response[probeHeaderSize:], signProbe(key, probeResponseTag, response[:probeHeaderSize]))
	return response
}

func signProbe(key []byte, tag string, header []byte) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(tag))
	_, _ = mac.Write(header)
	return mac.Sum(nil)
}

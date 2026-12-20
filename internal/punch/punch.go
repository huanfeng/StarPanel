package punch

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	"starpanel/internal/stun"
)

const (
	packetSize    = 130
	signedSize    = packetSize - sha256.Size
	maxRooms      = 256
	sessionExpiry = time.Minute
)

const (
	register byte = iota + 1
	registration
	hello
	acknowledge
)

type Config struct {
	Server    string
	Role      string
	PairCode  string
	AccessKey string
}

type Result struct {
	Public   string    `json:"public_endpoint,omitempty"`
	Peer     string    `json:"peer_endpoint,omitempty"`
	Verified bool      `json:"direct_udp_verified"`
	Finished time.Time `json:"finished_at"`
}

type member struct {
	endpoint netip.AddrPort
	seen     time.Time
}

type room struct {
	members [2]member
}

type message [packetSize]byte

func NewPairCode() (string, error) {
	var key [32]byte
	_, err := rand.Read(key[:])
	return base64.RawURLEncoding.EncodeToString(key[:]), err
}

func rendezvousKey(accessKey string) ([32]byte, error) {
	if len(accessKey) < 32 {
		return [32]byte{}, errors.New("NAT_TRAVERSE_KEY must contain at least 32 bytes")
	}
	return sha256.Sum256([]byte("nat-traverse rendezvous v1:" + accessKey)), nil
}

// Serve observes a source address and tells each authenticated participant the
// other participant's endpoint. It never handles application data.
func Serve(ctx context.Context, conn *net.UDPConn, accessKey string, publicSTUN bool) error {
	key, err := rendezvousKey(accessKey)
	if err != nil {
		return err
	}
	rooms := make(map[[32]byte]*room)
	var buffer [2048]byte
	var nextMaintenance time.Time
	stunBudget := 0
	for ctx.Err() == nil {
		now := time.Now()
		if !now.Before(nextMaintenance) {
			nextMaintenance = now.Add(time.Second)
			stunBudget = 200
			for id, active := range rooms {
				if now.Sub(active.members[0].seen) > sessionExpiry && now.Sub(active.members[1].seen) > sessionExpiry {
					delete(rooms, id)
				}
			}
		}
		if err := conn.SetReadDeadline(nextMaintenance); err != nil {
			return err
		}
		n, from, err := conn.ReadFromUDPAddrPort(buffer[:])
		if isTimeout(err) {
			continue
		}
		if err != nil {
			return err
		}
		now = time.Now()
		from = normalize(from)
		if n != packetSize {
			if publicSTUN && stunBudget > 0 {
				if reply, ok := stun.BindingResponse(buffer[:n], from); ok {
					stunBudget--
					_, _ = conn.WriteToUDPAddrPort(reply, from)
				}
			}
			continue
		}
		request := message(buffer[:n])
		if request[4] != register || !request.valid(key, now) {
			continue
		}
		roomID := [32]byte(request[14:46])
		active := rooms[roomID]
		if active == nil {
			if len(rooms) >= maxRooms {
				continue
			}
			active = &room{}
			rooms[roomID] = active
		}
		role := int(request[5])
		if current := active.members[role]; now.Sub(current.seen) <= sessionExpiry && current.endpoint != from {
			continue
		}
		active.members[role] = member{endpoint: from, seen: now}
		reply := newMessage(registration, request[5], roomID, [16]byte(request[46:62]), now)
		putEndpoint(reply[62:80], from)
		if other := active.members[1-role]; now.Sub(other.seen) <= sessionExpiry {
			putEndpoint(reply[80:98], other.endpoint)
		}
		reply.sign(key)
		_, _ = conn.WriteToUDPAddrPort(reply[:], from)
	}
	return nil
}

// Run uses the same socket for registration and direct peer checks. Verification
// requires an authenticated hello and an authenticated acknowledgement of this
// run's random challenge, both received directly from the advertised peer.
func Run(ctx context.Context, conn *net.UDPConn, network string, config Config) (result Result, failure error) {
	defer func() { result.Finished = time.Now().UTC() }()
	key, err := rendezvousKey(config.AccessKey)
	if err != nil {
		return result, err
	}
	pair, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(config.PairCode))
	if err != nil || len(pair) != 32 {
		return result, errors.New("invalid pair code; generate a fresh code with the tool")
	}
	roomID := sha256.Sum256(append([]byte("nat-traverse room v1:"), pair...))
	peerKey := sha256.Sum256(append([]byte("nat-traverse peer v1:"), pair...))
	var role byte
	switch strings.ToUpper(config.Role) {
	case "A":
	case "B":
		role = 1
	default:
		return result, errors.New("peer role must be A or B")
	}
	server, err := stun.Resolve(ctx, network, config.Server)
	if err != nil {
		return result, fmt.Errorf("resolve rendezvous server: %w", err)
	}
	var challenge [16]byte
	if _, err := rand.Read(challenge[:]); err != nil {
		return result, err
	}
	defer conn.SetReadDeadline(time.Time{})
	var peer netip.AddrPort
	var nextSend, completed time.Time
	var receivedHello, receivedAck bool
	var buffer [2048]byte
	for ctx.Err() == nil {
		now := time.Now()
		if !completed.IsZero() && now.Sub(completed) >= time.Second {
			return result, nil
		}
		if !now.Before(nextSend) {
			nextSend = now.Add(200 * time.Millisecond)
			request := newMessage(register, role, roomID, challenge, now)
			request.sign(key)
			if _, err := conn.WriteToUDPAddrPort(request[:], server); err != nil {
				return result, err
			}
			if peer.IsValid() {
				request := newMessage(hello, role, roomID, challenge, now)
				request.sign(peerKey)
				if _, err := conn.WriteToUDPAddrPort(request[:], peer); err != nil {
					return result, err
				}
			}
		}
		if err := conn.SetReadDeadline(nextSend); err != nil {
			return result, err
		}
		n, from, err := conn.ReadFromUDPAddrPort(buffer[:])
		if isTimeout(err) {
			continue
		}
		if err != nil {
			return result, err
		}
		if n != packetSize {
			continue
		}
		now = time.Now()
		from = normalize(from)
		packet := message(buffer[:n])
		if [32]byte(packet[14:46]) != roomID {
			continue
		}
		if from == server && packet[4] == registration && packet[5] == role &&
			[16]byte(packet[46:62]) == challenge && packet.valid(key, now) {
			if endpoint := getEndpoint(packet[62:80]); endpoint.IsValid() {
				result.Public = endpoint.String()
			}
			if endpoint := getEndpoint(packet[80:98]); endpoint.IsValid() && endpoint != peer && completed.IsZero() {
				peer = endpoint
				result.Peer = peer.String()
				receivedHello, receivedAck = false, false
			}
			continue
		}
		if from != peer || packet[5] != 1-role || !packet.valid(peerKey, now) {
			continue
		}
		switch packet[4] {
		case hello:
			receivedHello = true
			reply := newMessage(acknowledge, role, roomID, [16]byte(packet[46:62]), now)
			reply.sign(peerKey)
			if _, err := conn.WriteToUDPAddrPort(reply[:], peer); err != nil {
				return result, err
			}
		case acknowledge:
			if [16]byte(packet[46:62]) == challenge {
				receivedAck = true
			}
		}
		if receivedHello && receivedAck && completed.IsZero() {
			result.Verified = true
			completed = now
		}
	}
	if result.Verified {
		return result, nil
	}
	switch {
	case result.Public == "":
		return result, errors.New("rendezvous did not reply; check UDP reachability and the shared server key")
	case result.Peer == "":
		return result, errors.New("rendezvous reached, but the other role did not join with the same pair code")
	default:
		return result, errors.New("peer endpoint received, but no authenticated direct UDP round trip completed")
	}
}

func newMessage(kind, role byte, room [32]byte, nonce [16]byte, now time.Time) message {
	var packet message
	copy(packet[:], "NAT1")
	packet[4], packet[5] = kind, role
	binary.BigEndian.PutUint64(packet[6:14], uint64(now.Unix()))
	copy(packet[14:46], room[:])
	copy(packet[46:62], nonce[:])
	return packet
}

func (p *message) sign(key [32]byte) {
	mac := hmac.New(sha256.New, key[:])
	mac.Write(p[:signedSize])
	copy(p[signedSize:], mac.Sum(nil))
}

func (p *message) valid(key [32]byte, now time.Time) bool {
	timestamp := int64(binary.BigEndian.Uint64(p[6:14]))
	if string(p[:4]) != "NAT1" || p[5] > 1 ||
		timestamp < now.Add(-sessionExpiry).Unix() || timestamp > now.Add(sessionExpiry).Unix() {
		return false
	}
	mac := hmac.New(sha256.New, key[:])
	mac.Write(p[:signedSize])
	return hmac.Equal(p[signedSize:], mac.Sum(nil))
}

func putEndpoint(dst []byte, endpoint netip.AddrPort) {
	ip := endpoint.Addr().As16()
	copy(dst, ip[:])
	binary.BigEndian.PutUint16(dst[16:], endpoint.Port())
}

func getEndpoint(src []byte) netip.AddrPort {
	port := binary.BigEndian.Uint16(src[16:])
	if port == 0 {
		return netip.AddrPort{}
	}
	return netip.AddrPortFrom(netip.AddrFrom16([16]byte(src[:16])).Unmap(), port)
}

func normalize(endpoint netip.AddrPort) netip.AddrPort {
	return netip.AddrPortFrom(endpoint.Addr().Unmap(), endpoint.Port())
}

func isTimeout(err error) bool {
	var networkError net.Error
	return errors.As(err, &networkError) && networkError.Timeout()
}

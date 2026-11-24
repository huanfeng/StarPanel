package publish

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"easypanel/internal/udpmap"
)

type reachabilityTarget struct {
	Protocol string         `json:"protocol"`
	Endpoint netip.AddrPort `json:"endpoint"`
}

func (t reachabilityTarget) valid() bool {
	return (t.Protocol == "tcp" || t.Protocol == "udp") &&
		t.Endpoint.Addr().Is4() && PublicEndpoint(t.Endpoint)
}

func (t reachabilityTarget) update(now time.Time) Update {
	return Update{Event: t.Protocol + "_endpoint_verified", Transport: t.Protocol,
		Address: t.Endpoint.Addr().String(), Port: t.Endpoint.Port(), Checked: now}
}

// PreviewVerifiedMapping formats the same event as a successful external probe
// for an explicitly requested Webhook test with sample or observed endpoints.
func PreviewVerifiedMapping(protocol string, endpoint netip.AddrPort, hostname string, checked time.Time) Update {
	if protocol == "tcp" && hostname != "" {
		return httpsUpdate(Target{Hostname: hostname, Port: endpoint.Port()}, endpoint.Addr(), checked)
	}
	return (reachabilityTarget{Protocol: protocol, Endpoint: endpoint}).update(checked)
}

func VerifyReachability(ctx context.Context, endpoint, key, protocol string, mapped netip.AddrPort) (Update, error) {
	target := reachabilityTarget{Protocol: protocol, Endpoint: mapped}
	u, err := url.Parse(endpoint)
	if err != nil || !target.valid() || len(key) < 32 {
		return Update{}, errors.New("外部验证需要公网 IPv4 映射和至少 32 字节的共享密钥")
	}
	u.Path = strings.TrimRight(u.Path, "/") + "/reachability"
	u.RawPath = ""
	var result Update
	if err := post(ctx, u.String(), key, target, &result, verifierIPv4Transport); err != nil {
		return Update{}, err
	}
	if result.Checked.IsZero() || result != target.update(result.Checked) {
		return Update{}, errors.New("验证服务器返回的协议或地址与映射不一致")
	}
	return result, nil
}

func reachabilityHandler(key string, expectedAuth [32]byte, inFlight chan struct{}) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		auth := sha256.Sum256([]byte(r.Header.Get("Authorization")))
		if subtle.ConstantTimeCompare(auth[:], expectedAuth[:]) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 1024)
		decoder := json.NewDecoder(r.Body)
		decoder.DisallowUnknownFields()
		var target reachabilityTarget
		if err := decoder.Decode(&target); err != nil || !target.valid() || !errors.Is(decoder.Decode(new(any)), io.EOF) {
			http.Error(w, "invalid endpoint", http.StatusBadRequest)
			return
		}
		from, err := netip.ParseAddrPort(r.RemoteAddr)
		if err != nil || from.Addr().Unmap() != target.Endpoint.Addr() {
			http.Error(w, "probe requires the same direct public source address", http.StatusBadRequest)
			return
		}
		select {
		case inFlight <- struct{}{}:
			defer func() { <-inFlight }()
		default:
			http.Error(w, "busy", http.StatusTooManyRequests)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 4*time.Second)
		defer cancel()
		if target.Protocol == "udp" {
			err = udpmap.Probe(ctx, target.Endpoint, key)
		} else {
			var conn net.Conn
			conn, err = (&net.Dialer{}).DialContext(ctx, "tcp4", target.Endpoint.String())
			if err == nil {
				_ = conn.Close()
			}
		}
		if err != nil {
			http.Error(w, "endpoint verification failed", http.StatusBadGateway)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(target.update(time.Now().UTC()))
	}
}

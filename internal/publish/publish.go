package publish

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

type Target struct {
	Hostname string `json:"hostname"`
	Port     uint16 `json:"port"`
}

type Record struct {
	Name  string `json:"name"`
	Type  string `json:"type"`
	Value string `json:"value"`
}

// Update keeps the DNS value and port-dependent redirect together. An HTTPS
// update comes only from an external probe; a STUN update reports UDP telemetry.
type Update struct {
	RuleID    string `json:"rule_id,omitempty"`
	RuleName  string `json:"rule_name,omitempty"`
	Event     string `json:"event"`
	Transport string `json:"transport"`
	Address   string `json:"address"`
	Port      uint16 `json:"port"`
	// Domain and IPVersion are set by DDNS deliveries, which have no port.
	Domain    string    `json:"domain,omitempty"`
	IPVersion string    `json:"ip_version,omitempty"`
	DNS       *Record   `json:"dns,omitempty"`
	URL       string    `json:"https_url,omitempty"`
	Checked   time.Time `json:"checked_at"`
}

func ObservedUDP(endpoint netip.AddrPort) Update {
	return ObservedMapping("udp", endpoint, time.Now().UTC())
}

func ObservedMapping(transport string, endpoint netip.AddrPort, checked time.Time) Update {
	return Update{
		Event: transport + "_mapping_observed", Transport: transport, Address: endpoint.Addr().String(),
		Port: endpoint.Port(), Checked: checked,
	}
}

func VerifiedUDP(endpoint netip.AddrPort, checked time.Time) Update {
	update := ObservedUDP(endpoint)
	update.Event = "udp_punch_verified"
	update.Checked = checked
	return update
}

func PublicEndpoint(endpoint netip.AddrPort) bool {
	return endpoint.IsValid() && endpoint.Port() != 0 && publicIP(endpoint.Addr())
}

func Verify(ctx context.Context, endpoint, key string, target Target) (Update, error) {
	return verify(ctx, endpoint, key, target, verifierTransport)
}

// VerifyMapping requires the independently observed TCP mapping, including its
// IP, to agree with the address actually reached from the external verifier.
func VerifyMapping(ctx context.Context, endpoint, key, hostname string, mapped netip.AddrPort) (Update, error) {
	return verifyMapping(ctx, endpoint, key, hostname, mapped, verifierIPv4Transport)
}

func verifyMapping(ctx context.Context, endpoint, key, hostname string, mapped netip.AddrPort, transport http.RoundTripper) (Update, error) {
	if !mapped.Addr().Is4() || !PublicEndpoint(mapped) {
		return Update{}, errors.New("TCP STUN did not report a public IPv4 endpoint")
	}
	target := Target{Hostname: hostname, Port: mapped.Port()}
	update, err := verify(ctx, endpoint, key, target, transport)
	if err != nil {
		return Update{}, err
	}
	if update.Address != mapped.Addr().String() {
		return Update{}, errors.New("verifier public IPv4 address differs from the TCP STUN mapping")
	}
	return update, nil
}

func verify(ctx context.Context, endpoint, key string, target Target, transport http.RoundTripper) (Update, error) {
	var update Update
	if !target.valid() || len(key) < 32 {
		return update, errors.New("verify requires a public hostname, nonzero port and a shared key of at least 32 bytes")
	}
	if err := post(ctx, endpoint, key, target, &update, transport); err != nil {
		return Update{}, err
	}
	ip, err := netip.ParseAddr(update.Address)
	if err != nil || !publicIP(ip) || update.Checked.IsZero() {
		return Update{}, errors.New("verifier returned an invalid address or time")
	}
	expected := httpsUpdate(target, ip, update.Checked)
	if update.Event != expected.Event || update.Transport != expected.Transport ||
		update.Port != expected.Port || update.URL != expected.URL ||
		update.DNS == nil || *update.DNS != *expected.DNS {
		return Update{}, errors.New("verifier response does not match the requested HTTPS target")
	}
	return update, nil
}

func Send(ctx context.Context, endpoint, token string, update Update) error {
	return post(ctx, endpoint, token, update, nil, nil)
}

func HTTPSURL(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && u.Fragment == ""
}

// WebhookURL 是自定义 Webhook 的地址校验：家用场景常需调用内网 HTTP 接口，
// 因此除 HTTPS 外也接受 HTTP（界面会提示明文传输的风险）。仍不允许内嵌凭据和片段。
func WebhookURL(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Hostname() != "" && u.User == nil && u.Fragment == ""
}

func post(ctx context.Context, endpoint, token string, body, result any, transport http.RoundTripper) error {
	if !HTTPSURL(endpoint) {
		return errors.New("endpoint must be an HTTPS URL without embedded credentials")
	}
	data, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	client := &http.Client{
		Transport:     transport,
		Timeout:       8 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	res, err := client.Do(req)
	if err != nil {
		// Transport errors can contain the entire configured webhook URL.
		var urlError *url.Error
		if errors.As(err, &urlError) {
			err = urlError.Err
		}
		return fmt.Errorf("request failed: %w", err)
	}
	defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return fmt.Errorf("server returned HTTP %d", res.StatusCode)
	}
	if result == nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 4096))
		return nil
	}
	return json.NewDecoder(io.LimitReader(res.Body, 4096)).Decode(result)
}

var verifierTransport = &http.Transport{
	DialContext:         (&net.Dialer{Timeout: 4 * time.Second}).DialContext,
	TLSHandshakeTimeout: 4 * time.Second,
	DisableKeepAlives:   true,
}

var verifierIPv4Transport = &http.Transport{
	DialContext: func(ctx context.Context, _, address string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 4 * time.Second}).DialContext(ctx, "tcp4", address)
	},
	TLSHandshakeTimeout: 4 * time.Second,
	DisableKeepAlives:   true,
}

// Verifier must be reached directly from outside the host's NAT. It uses the
// requesting connection's public source IP, never a forwarded or asserted IP.
func Verifier(key string, allowedDomain string) (http.Handler, error) {
	if len(key) < 32 {
		return nil, errors.New("NAT_TRAVERSE_KEY must contain at least 32 bytes")
	}
	allowedDomain = strings.ToLower(strings.TrimSuffix(allowedDomain, "."))
	if !(Target{Hostname: allowedDomain, Port: 443}).valid() {
		return nil, errors.New("verify-domain must be an exact public name or public domain suffix")
	}
	expectedAuth := sha256.Sum256([]byte("Bearer " + key))
	inFlight := make(chan struct{}, 4)
	mux := http.NewServeMux()
	mux.HandleFunc("POST /verify/reachability", reachabilityHandler(key, expectedAuth, inFlight))
	mux.HandleFunc("POST /verify", func(w http.ResponseWriter, r *http.Request) {
		auth := sha256.Sum256([]byte(r.Header.Get("Authorization")))
		if subtle.ConstantTimeCompare(auth[:], expectedAuth[:]) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		select {
		case inFlight <- struct{}{}:
			defer func() { <-inFlight }()
		default:
			http.Error(w, "busy", http.StatusTooManyRequests)
			return
		}
		from, err := netip.ParseAddrPort(r.RemoteAddr)
		if err != nil || !publicIP(from.Addr()) {
			http.Error(w, "probe requires a direct public source address", http.StatusBadRequest)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 1024)
		decoder := json.NewDecoder(r.Body)
		decoder.DisallowUnknownFields()
		var target Target
		if err := decoder.Decode(&target); err != nil || !target.valid() ||
			(target.Hostname != allowedDomain && !strings.HasSuffix(target.Hostname, "."+allowedDomain)) {
			http.Error(w, "invalid or disallowed HTTPS hostname or port", http.StatusBadRequest)
			return
		}
		if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		ip := from.Addr().Unmap()
		update := httpsUpdate(target, ip, time.Now().UTC())
		if err := checkHTTPS(r.Context(), update.URL, netip.AddrPortFrom(ip, target.Port)); err != nil {
			http.Error(w, "target HTTPS verification failed", http.StatusBadGateway)
			return
		}
		update.Checked = time.Now().UTC()
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(update)
	})
	return mux, nil
}

func checkHTTPS(ctx context.Context, targetURL string, endpoint netip.AddrPort) error {
	dialer := net.Dialer{Timeout: 3 * time.Second}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, endpoint.String())
		},
		DisableKeepAlives:   true,
		TLSHandshakeTimeout: 3 * time.Second,
	}
	client := &http.Client{
		Transport:     transport,
		Timeout:       5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return err
	}
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return fmt.Errorf("HTTPS target returned HTTP %d", response.StatusCode)
	}
	return nil
}

func httpsUpdate(target Target, ip netip.Addr, checked time.Time) Update {
	recordType := "A"
	if ip.Is6() {
		recordType = "AAAA"
	}
	host := target.Hostname
	if target.Port != 443 {
		host = net.JoinHostPort(host, strconv.FormatUint(uint64(target.Port), 10))
	}
	return Update{
		Event: "https_endpoint_verified", Transport: "tcp", Address: ip.String(), Port: target.Port,
		URL: "https://" + host + "/", Checked: checked,
		DNS: &Record{Name: target.Hostname, Type: recordType, Value: ip.String()},
	}
}

func (t Target) valid() bool {
	host := t.Hostname
	if t.Port == 0 || len(host) > 253 || !strings.Contains(host, ".") ||
		strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".local") ||
		strings.HasSuffix(host, ".home.arpa") {
		return false
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return false
			}
		}
	}
	return true
}

func ValidHostname(host string) bool {
	return (Target{Hostname: host, Port: 443}).valid()
}

var carrierRange = netip.MustParsePrefix("100.64.0.0/10")

func publicIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.IsGlobalUnicast() && !ip.IsPrivate() && !carrierRange.Contains(ip)
}

package stunconfig

import (
	"context"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	upstreamPath      = "/pradt2/always-online-stun/"
	upstreamRaw       = "https://raw.githubusercontent.com" + upstreamPath + "master/"
	DefaultTCPFeedURL = upstreamRaw + "valid_hosts_tcp.txt"
	DefaultUDPFeedURL = upstreamRaw + "valid_hosts.txt"
	maxFeedBytes      = 256 << 10
	maxFeedLineBytes  = 1024
	maxFeedServers    = 512
	feedTimeout       = 8 * time.Second
)

func fetchFeed(ctx context.Context, transport http.RoundTripper, source string) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, feedTimeout)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, source, nil)
	if err != nil {
		return nil, errors.New("STUN 列表来源无效")
	}
	request.Header.Set("Accept", "text/plain, application/octet-stream;q=0.8")
	client := http.Client{
		Transport: transport,
		Timeout:   feedTimeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	response, err := client.Do(request)
	if err != nil {
		var requestError *url.Error
		if errors.As(err, &requestError) {
			err = requestError.Err
		}
		return nil, fmt.Errorf("STUN 列表下载失败: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("STUN 列表来源返回 HTTP %d", response.StatusCode)
	}
	media, _, _ := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if media == "text/html" || media == "application/xhtml+xml" {
		return nil, errors.New("STUN 列表来源返回了网页，请填写文本列表的直接地址")
	}
	if response.ContentLength > maxFeedBytes {
		return nil, errors.New("STUN 列表超过 256 KiB")
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maxFeedBytes+1))
	if err != nil {
		return nil, fmt.Errorf("STUN 列表读取失败: %w", err)
	}
	if len(body) > maxFeedBytes {
		return nil, errors.New("STUN 列表超过 256 KiB")
	}
	servers := parseFeed(string(body))
	if len(servers) == 0 {
		return nil, errors.New("STUN 列表没有有效的主机:端口记录")
	}
	return servers, nil
}

func parseFeed(body string) []string {
	body = strings.TrimPrefix(body, "\ufeff")
	if strings.HasPrefix(strings.TrimSpace(body), "<") {
		return nil
	}
	var servers []string
	seen := make(map[string]bool)
	for line := range strings.SplitSeq(body, "\n") {
		if len(line) > maxFeedLineBytes {
			continue
		}
		entry, _, _ := strings.Cut(line, "#")
		server, ok := normalizeEndpoint(entry)
		if !ok || seen[server] {
			continue
		}
		seen[server] = true
		servers = append(servers, server)
		if len(servers) == maxFeedServers {
			break
		}
	}
	return servers
}

func normalizeFeedURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	if len(raw) > 2048 {
		return "", errors.New("列表地址过长")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Fragment != "" || u.Opaque != "" || u.Host == "" {
		return "", errors.New("列表地址必须使用 HTTPS，且不能包含账号密码或片段")
	}
	host, ok := normalizeHost(u.Hostname())
	if !ok || strings.HasSuffix(u.Host, ":") || (strings.HasPrefix(u.Host, "[") && !strings.Contains(host, ":")) {
		return "", errors.New("列表地址的主机或端口无效")
	}
	if port := u.Port(); port != "" {
		number, ok := parsePort(port)
		if !ok {
			return "", errors.New("列表地址的主机或端口无效")
		}
		u.Host = net.JoinHostPort(host, strconv.FormatUint(number, 10))
	} else if strings.Contains(host, ":") {
		u.Host = "[" + host + "]"
	} else {
		u.Host = host
	}
	if u.Host == "github.com" && u.RawPath == "" {
		switch u.Path {
		case upstreamPath + "blob/master/valid_hosts_tcp.txt":
			u.Host = "raw.githubusercontent.com"
			u.Path = upstreamPath + "master/valid_hosts_tcp.txt"
		case upstreamPath + "blob/master/valid_hosts.txt":
			u.Host = "raw.githubusercontent.com"
			u.Path = upstreamPath + "master/valid_hosts.txt"
		}
	}
	return u.String(), nil
}

func normalizeServers(entries []string, skipBlank bool) ([]string, error) {
	servers := make([]string, 0, len(entries))
	seen := make(map[string]bool, len(entries))
	for idx, raw := range entries {
		if skipBlank && strings.TrimSpace(raw) == "" {
			continue
		}
		server, ok := normalizeEndpoint(raw)
		if !ok {
			return nil, fmt.Errorf("第 %d 个服务器必须是有效的主机:端口", idx+1)
		}
		if !seen[server] {
			servers = append(servers, server)
			seen[server] = true
		}
	}
	return servers, nil
}

func normalizeEndpoint(raw string) (string, bool) {
	raw = strings.TrimSpace(raw)
	host, port, err := net.SplitHostPort(raw)
	if err != nil || len(raw) > 261 {
		return "", false
	}
	name, validHost := normalizeHost(host)
	number, validPort := parsePort(port)
	if !validHost || !validPort || (strings.HasPrefix(raw, "[") && !strings.Contains(name, ":")) {
		return "", false
	}
	return net.JoinHostPort(name, strconv.FormatUint(number, 10)), true
}

func parsePort(port string) (uint64, bool) {
	number, err := strconv.ParseUint(port, 10, 16)
	return number, err == nil && number != 0
}

func normalizeHost(host string) (string, bool) {
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.String(), ip.Zone() == "" && !ip.IsUnspecified() && !ip.IsMulticast()
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if host == "" || len(host) > 253 {
		return "", false
	}
	hasLetterOrHyphen := false
	for label := range strings.SplitSeq(host, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", false
		}
		for _, ch := range label {
			switch {
			case 'a' <= ch && ch <= 'z', ch == '-':
				hasLetterOrHyphen = true
			case '0' <= ch && ch <= '9':
			default:
				return "", false
			}
		}
	}
	return host, hasLetterOrHyphen
}

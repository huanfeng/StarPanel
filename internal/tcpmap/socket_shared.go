package tcpmap

import (
	"context"
	"errors"
	"net"
	"net/netip"
)

func listenShared(ctx context.Context, address string) (net.Listener, error) {
	local, err := netip.ParseAddrPort(address)
	if err != nil || !local.Addr().Is4() || local.Addr().IsUnspecified() {
		return nil, errors.New("TCP mapping listener requires a specific local IPv4 address and port")
	}
	config := net.ListenConfig{Control: sharedListenControl}
	return config.Listen(ctx, "tcp4", address)
}

func dialShared(ctx context.Context, local net.Addr, address string) (net.Conn, error) {
	source, ok := local.(*net.TCPAddr)
	if !ok || source == nil || source.IP.To4() == nil || source.IP.IsUnspecified() || source.Port <= 0 {
		return nil, errors.New("TCP mapping connections require the listener's local IPv4 address and port")
	}
	dialer := net.Dialer{LocalAddr: source, Control: sharedDialControl}
	return dialer.DialContext(ctx, "tcp4", address)
}

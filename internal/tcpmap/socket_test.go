//go:build linux || windows

package tcpmap

import (
	"context"
	"net"
	"testing"
	"time"
)

func TestSharedSocketKeepsListenerAndOutgoingConnections(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	listener, err := listenShared(ctx, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	for i := 0; i < 2; i++ {
		// Distinct destinations allow both connections to use the same source
		// port at once while the listener accepts incoming connections.
		remote, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer remote.Close()
		outgoing, err := dialShared(ctx, listener.Addr(), remote.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer outgoing.Close()
		if got, want := outgoing.LocalAddr().String(), listener.Addr().String(); got != want {
			t.Fatalf("outgoing local address %s, want %s", got, want)
		}
		accepted := acceptTestConnection(t, remote)
		defer accepted.Close()
		if got, want := accepted.RemoteAddr().String(), listener.Addr().String(); got != want {
			t.Fatalf("remote observed source %s, want %s", got, want)
		}
	}

	incoming, err := (&net.Dialer{}).DialContext(ctx, "tcp4", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer incoming.Close()
	accepted := acceptTestConnection(t, listener)
	defer accepted.Close()
	if got, want := accepted.RemoteAddr().String(), incoming.LocalAddr().String(); got != want {
		t.Fatalf("listener accepted source %s, want %s", got, want)
	}
}

func acceptTestConnection(t *testing.T, listener net.Listener) net.Conn {
	t.Helper()
	if err := listener.(*net.TCPListener).SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	conn, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	return conn
}

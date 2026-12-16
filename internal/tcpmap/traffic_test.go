package tcpmap

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	"easypanel/internal/traffic"
)

func TestForwardingCountsTrafficAndConnections(t *testing.T) {
	backend, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = backend.Close() })
	go func() {
		for {
			conn, err := backend.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				buf := make([]byte, 4)
				if _, err := io.ReadFull(conn, buf); err == nil {
					_, _ = conn.Write([]byte("pong-pong"))
				}
			}()
		}
	}()
	counters := new(traffic.Counters)
	mapper, err := Start(t.Context(), Config{
		Listen: "127.0.0.1:0", Target: backend.Addr().String(), Interval: time.Hour,
		ForwardOnly: true, Traffic: counters,
	}, func(context.Context, Report) {})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(mapper.Close)
	client, err := net.Dial("tcp4", mapper.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 9)
	if _, err := io.ReadFull(client, reply); err != nil {
		t.Fatal(err)
	}
	if s := counters.Snapshot(); s.Active != 1 || s.Total != 1 || s.BytesIn != 4 || s.BytesOut != 9 {
		t.Fatalf("while open: %+v", s)
	}
	_ = client.Close()
	deadline := time.Now().Add(2 * time.Second)
	for counters.Snapshot().Active != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("connection still counted: %+v", counters.Snapshot())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

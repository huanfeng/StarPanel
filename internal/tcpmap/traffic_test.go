package tcpmap

import (
	"context"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"starpanel/internal/traffic"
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
	// 出站字节在写给客户端之后才累加，客户端收到回复时可能还没记上
	counted := time.Now().Add(2 * time.Second)
	for {
		s := counters.Snapshot()
		if s.Active == 1 && s.Total == 1 && s.BytesIn == 4 && s.BytesOut == 9 {
			break
		}
		if time.Now().After(counted) {
			t.Fatalf("while open: %+v", s)
		}
		time.Sleep(10 * time.Millisecond)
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

func TestForwardingRejectsConnectionsBeyondLimit(t *testing.T) {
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
			go func() { _, _ = io.Copy(io.Discard, conn); conn.Close() }()
		}
	}()
	activities := make(chan string, 16)
	counters := new(traffic.Counters)
	mapper, err := Start(t.Context(), Config{
		Listen: "127.0.0.1:0", Target: backend.Addr().String(), Interval: time.Hour, ForwardOnly: true,
		Traffic: counters, MaxConns: 1, Activity: func(m string) { activities <- m },
	}, func(context.Context, Report) {})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(mapper.Close)
	first, err := net.Dial("tcp4", mapper.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = first.Close() })
	deadline := time.Now().Add(2 * time.Second)
	for counters.Snapshot().Active != 1 {
		if time.Now().After(deadline) {
			t.Fatal("first connection was not forwarded")
		}
		time.Sleep(10 * time.Millisecond)
	}
	for range 2 {
		extra, err := net.Dial("tcp4", mapper.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		_ = extra.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, err := extra.Read(make([]byte, 1)); err == nil {
			t.Fatal("connection beyond the limit stayed open")
		}
		_ = extra.Close()
	}
	warnings := 0
	for len(activities) > 0 {
		if m := <-activities; strings.Contains(m, "上限 1") {
			warnings++
		}
	}
	if warnings != 1 {
		t.Fatalf("expected one rate-limited warning, got %d", warnings)
	}
	if s := counters.Snapshot(); s.Total != 1 {
		t.Fatalf("rejected connections must not be counted: %+v", s)
	}
}

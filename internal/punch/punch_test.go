package punch

import (
	"context"
	"net"
	"testing"
	"time"

	"easypanel/internal/stun"
)

func TestDirectPunchAndBuiltInSTUN(t *testing.T) {
	server, left, right := openSocket(t), openSocket(t), openSocket(t)
	accessKey, err := NewPairCode()
	if err != nil {
		t.Fatal(err)
	}
	pairCode, err := NewPairCode()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, server, accessKey, true) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	serverAddress := server.LocalAddr().String()
	report := stun.Probe(ctx, left, "udp4", []string{serverAddress})
	if len(report.Samples) != 1 || report.Samples[0].Mapped != left.LocalAddr().String() {
		t.Fatalf("built-in STUN report: %+v", report)
	}
	type outcome struct {
		result Result
		err    error
	}
	leftDone := make(chan outcome, 1)
	go func() {
		result, err := Run(ctx, left, "udp4", Config{Server: serverAddress, Role: "A", PairCode: pairCode, AccessKey: accessKey})
		leftDone <- outcome{result: result, err: err}
	}()
	rightResult, rightErr := Run(ctx, right, "udp4", Config{Server: serverAddress, Role: "B", PairCode: pairCode, AccessKey: accessKey})
	leftResult := <-leftDone
	if leftResult.err != nil || !leftResult.result.Verified ||
		leftResult.result.Public != left.LocalAddr().String() || leftResult.result.Peer != right.LocalAddr().String() {
		t.Errorf("left: %+v, %v", leftResult.result, leftResult.err)
	}
	if rightErr != nil || !rightResult.Verified ||
		rightResult.Public != right.LocalAddr().String() || rightResult.Peer != left.LocalAddr().String() {
		t.Errorf("right: %+v, %v", rightResult, rightErr)
	}

	unpaired, err := NewPairCode()
	if err != nil {
		t.Fatal(err)
	}
	unpairedCtx, cancelUnpaired := context.WithTimeout(ctx, 600*time.Millisecond)
	defer cancelUnpaired()
	result, err := Run(unpairedCtx, left, "udp4", Config{Server: serverAddress, Role: "A", PairCode: unpaired, AccessKey: accessKey})
	if err == nil || result.Verified || result.Public == "" || result.Peer != "" {
		t.Errorf("unpaired: %+v, %v", result, err)
	}
}

func openSocket(t *testing.T) *net.UDPConn {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

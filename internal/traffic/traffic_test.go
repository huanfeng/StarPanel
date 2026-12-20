package traffic

import (
	"bytes"
	"io"
	"net"
	"strings"
	"testing"
)

func TestCountersAndCopy(t *testing.T) {
	var c Counters
	done := c.Open()
	var dst bytes.Buffer
	n, err := Copy(&dst, strings.NewReader(strings.Repeat("x", 100_000)), c.AddIn)
	if err != nil || n != 100_000 || dst.Len() != 100_000 {
		t.Fatalf("copy: %d %v", n, err)
	}
	c.AddOut(42)
	if s := c.Snapshot(); s.BytesIn != 100_000 || s.BytesOut != 42 || s.Active != 1 || s.Total != 1 {
		t.Fatalf("snapshot %+v", s)
	}
	done()
	done() // 重复调用不应让计数变负
	if s := c.Snapshot(); s.Active != 0 || s.Total != 1 {
		t.Fatalf("after close %+v", s)
	}
	var nilCounters *Counters
	nilCounters.AddIn(1)
	nilCounters.Open()()
	if nilCounters.Snapshot() != (Snapshot{}) {
		t.Fatal("nil counters must be inert")
	}
}

// 真实 TCP 连接之间复制：数据完整、计数准确（跨越多个缓冲区）。
func TestCopyBetweenTCPConnections(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	sink, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()
	payload := bytes.Repeat([]byte("0123456789abcdef"), (3<<20+12345)/16)
	go func() {
		conn, err := net.Dial("tcp4", listener.Addr().String())
		if err != nil {
			return
		}
		_, _ = conn.Write(payload)
		_ = conn.Close()
	}()
	received := make(chan []byte, 1)
	go func() {
		conn, err := sink.Accept()
		if err != nil {
			received <- nil
			return
		}
		data, _ := io.ReadAll(conn)
		received <- data
	}()
	src, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	dst, err := net.Dial("tcp4", sink.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	var counted int
	n, err := Copy(dst, src, func(k int) { counted += k })
	_ = dst.Close()
	if err != nil || n != int64(len(payload)) || counted != len(payload) {
		t.Fatalf("copied %d (counted %d) of %d: %v", n, counted, len(payload), err)
	}
	if got := <-received; !bytes.Equal(got, payload) {
		t.Fatalf("payload corrupted: got %d bytes", len(got))
	}
}

// BenchmarkCopyTCP 测量 TCP 连接之间的转发吞吐。
func BenchmarkCopyTCP(b *testing.B) {
	const size = 64 << 20
	b.SetBytes(size)
	for b.Loop() {
		in, out := tcpPair(b)
		sinkIn, sinkOut := tcpPair(b)
		go func() {
			chunk := make([]byte, 1<<20)
			for sent := 0; sent < size; sent += len(chunk) {
				if _, err := in.Write(chunk); err != nil {
					return
				}
			}
			_ = in.Close()
		}()
		go func() { _, _ = io.Copy(io.Discard, sinkOut) }()
		if n, err := Copy(sinkIn, out, func(int) {}); err != nil || n != size {
			b.Fatalf("copied %d: %v", n, err)
		}
		_ = sinkIn.Close()
		_ = out.Close()
	}
}

func tcpPair(tb testing.TB) (client, server *net.TCPConn) {
	tb.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		tb.Fatal(err)
	}
	defer listener.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		conn, _ := listener.Accept()
		accepted <- conn
	}()
	dialed, err := net.Dial("tcp4", listener.Addr().String())
	if err != nil {
		tb.Fatal(err)
	}
	return dialed.(*net.TCPConn), (<-accepted).(*net.TCPConn)
}

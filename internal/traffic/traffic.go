// Package traffic 为转发规则统计流量与连接，供管理界面显示（对应 Lucky 规则列表的上下行与连接数）。
package traffic

import (
	"io"
	"sync/atomic"
)

// Counters 可被多个转发协程并发更新。零值可用；nil 指针上的方法都是空操作。
type Counters struct {
	in, out       atomic.Uint64 // in：从公网客户端收到并送往目标；out：从目标送回客户端
	active, total atomic.Int64
}

// Snapshot 是某一时刻的统计。In/Out 以字节计；Active 为当前 TCP 连接数或 UDP 会话数。
type Snapshot struct {
	BytesIn  uint64 `json:"bytes_in"`
	BytesOut uint64 `json:"bytes_out"`
	Active   int64  `json:"active"`
	Total    int64  `json:"total"`
}

func (c *Counters) Snapshot() Snapshot {
	if c == nil {
		return Snapshot{}
	}
	return Snapshot{BytesIn: c.in.Load(), BytesOut: c.out.Load(), Active: c.active.Load(), Total: c.total.Load()}
}

func (c *Counters) AddIn(n int) {
	if c != nil && n > 0 {
		c.in.Add(uint64(n))
	}
}

func (c *Counters) AddOut(n int) {
	if c != nil && n > 0 {
		c.out.Add(uint64(n))
	}
}

// Open 记录一个新连接/会话，返回的函数在其结束时调用一次。
func (c *Counters) Open() (closed func()) {
	if c == nil {
		return func() {}
	}
	c.active.Add(1)
	c.total.Add(1)
	var once atomic.Bool
	return func() {
		if once.CompareAndSwap(false, true) {
			c.active.Add(-1)
		}
	}
}

// Copy 与 io.Copy 相同，但边复制边计数，使长连接的流量实时可见。
func Copy(dst io.Writer, src io.Reader, add func(int)) (int64, error) {
	buffer := make([]byte, 64<<10)
	var written int64
	for {
		n, readErr := src.Read(buffer)
		if n > 0 {
			m, writeErr := dst.Write(buffer[:n])
			if m > 0 {
				written += int64(m)
				add(m)
			}
			if writeErr != nil {
				return written, writeErr
			}
			if m != n {
				return written, io.ErrShortWrite
			}
		}
		if readErr == io.EOF {
			return written, nil
		}
		if readErr != nil {
			return written, readErr
		}
	}
}

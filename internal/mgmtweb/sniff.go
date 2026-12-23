package mgmtweb

import (
	"net"
	"net/http"
	"sync"
	"time"
)

// 同一个端口同时认出 TLS 与明文 HTTP：明文请求跳到 https，免得用户手动改地址。
// TLS 连接以握手记录类型 0x16 开头，HTTP 请求以方法名开头，读一个字节即可区分。

const (
	tlsHandshake = 0x16
	sniffTimeout = 5 * time.Second
)

// splitListener 把一个监听拆成 TLS 和明文两路。
type splitListener struct {
	net.Listener
	secure, plain chan net.Conn
	done          chan struct{}
	once          sync.Once
	err           error
}

func split(ln net.Listener) (secure, plain net.Listener) {
	s := &splitListener{Listener: ln, secure: make(chan net.Conn), plain: make(chan net.Conn), done: make(chan struct{})}
	go s.accept()
	return &side{s, s.secure}, &side{s, s.plain}
}

func (s *splitListener) accept() {
	for {
		c, err := s.Listener.Accept()
		if err != nil {
			s.stop(err)
			return
		}
		go s.dispatch(c)
	}
}

// dispatch 在单独的协程里读首字节，慢连接不会挡住后面的连接。
func (s *splitListener) dispatch(c net.Conn) {
	first := make([]byte, 1)
	_ = c.SetReadDeadline(time.Now().Add(sniffTimeout))
	if _, err := c.Read(first); err != nil {
		_ = c.Close()
		return
	}
	_ = c.SetReadDeadline(time.Time{})
	out := s.plain
	if first[0] == tlsHandshake {
		out = s.secure
	}
	select {
	case out <- &peeked{Conn: c, head: first}:
	case <-s.done:
		_ = c.Close()
	}
}

func (s *splitListener) stop(err error) {
	s.once.Do(func() {
		s.err = err
		close(s.done)
		_ = s.Listener.Close()
	})
}

type side struct {
	*splitListener
	conns chan net.Conn
}

func (s *side) Accept() (net.Conn, error) {
	select {
	case c := <-s.conns:
		return c, nil
	case <-s.done:
		return nil, s.err
	}
}

func (s *side) Close() error {
	s.stop(net.ErrClosed)
	return nil
}

// peeked 把探测时读走的字节还给后续读取。
type peeked struct {
	net.Conn
	head []byte
}

func (p *peeked) Read(b []byte) (int, error) {
	if len(p.head) > 0 {
		n := copy(b, p.head)
		p.head = p.head[n:]
		return n, nil
	}
	return p.Conn.Read(b)
}

// toHTTPS 跳到固定的管理地址：管理界面只接受这个 Host，也避免被请求里的 Host 带到别处。
func toHTTPS(address string) *http.Server {
	return &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Connection", "close")
			http.Redirect(w, r, "https://"+address+r.URL.RequestURI(), http.StatusTemporaryRedirect)
		}),
		ReadHeaderTimeout: 3 * time.Second,
		ReadTimeout:       8 * time.Second,
		WriteTimeout:      8 * time.Second,
		MaxHeaderBytes:    8 << 10,
	}
}

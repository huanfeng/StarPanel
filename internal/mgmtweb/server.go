// Package mgmtweb 运行管理界面的 HTTPS 监听，端口可在运行中修改；同一端口上的明文请求跳到 https。
package mgmtweb

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

type Server struct {
	handler http.Handler
	cert    *tls.Certificate
	ip      string

	mu     sync.Mutex
	main   *http.Server
	port   int
	failed chan error
}

// New 创建尚未监听的服务。
func New(ip string, cert *tls.Certificate, handler http.Handler) *Server {
	return &Server{ip: ip, cert: cert, handler: handler, failed: make(chan error, 1)}
}

// Start 打开监听。
func (s *Server) Start(port int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	ln, err := s.listen(port)
	if err != nil {
		return err
	}
	s.port = ln.Addr().(*net.TCPAddr).Port
	s.main = s.serve(ln)
	return nil
}

// Apply 更换端口。新端口打开成功才关闭旧的，失败时保持原状。
func (s *Server) Apply(port int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if port == s.port {
		return nil
	}
	ln, err := s.listen(port)
	if err != nil {
		return fmt.Errorf("无法监听端口 %d：%s", port, Explain(err))
	}
	old := s.main
	s.port, s.main = port, s.serve(ln)
	go shutdown(old) // 让发起修改的请求先完成
	return nil
}

// Port 返回当前端口。
func (s *Server) Port() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.port
}

// Addr 返回监听地址（含端口）。
func (s *Server) Addr() string {
	return net.JoinHostPort(s.ip, strconv.Itoa(s.Port()))
}

// Wait 阻塞到 ctx 结束或监听异常退出，然后关闭监听。
func (s *Server) Wait(ctx context.Context) error {
	var err error
	select {
	case <-ctx.Done():
	case err = <-s.failed:
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	shutdown(s.main)
	return err
}

// Explain 把监听错误转成可操作的说明。
func Explain(err error) string {
	switch {
	case errors.Is(err, syscall.EACCES):
		return "没有权限监听低于 1024 的端口，请改用 1024 及以上的端口，或在宿主机放开 net.ipv4.ip_unprivileged_port_start"
	case errors.Is(err, syscall.EADDRINUSE):
		return "端口已被占用"
	}
	return err.Error()
}

func (s *Server) listen(port int) (net.Listener, error) {
	return net.Listen("tcp", net.JoinHostPort(s.ip, strconv.Itoa(port)))
}

func (s *Server) serve(ln net.Listener) *http.Server {
	hs := &http.Server{
		Handler:           s.handler,
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{*s.cert}},
		ReadHeaderTimeout: 3 * time.Second,
		ReadTimeout:       8 * time.Second,
		WriteTimeout:      12 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	secure, plain := split(ln)
	// hs 关闭时监听随之关闭，明文一侧的服务自行退出。
	address := net.JoinHostPort(s.ip, strconv.Itoa(ln.Addr().(*net.TCPAddr).Port))
	go func() { _ = toHTTPS(strings.TrimSuffix(address, ":443")).Serve(plain) }()
	go func() {
		if err := hs.ServeTLS(secure, "", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
			select {
			case s.failed <- err:
			default:
			}
		}
	}()
	return hs
}

func shutdown(hs *http.Server) {
	if hs == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := hs.Shutdown(ctx); err != nil {
		_ = hs.Close()
	}
}

package easytier

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sync"
	"time"
)

// Agent 在独立的 starpanel-net 容器中以 root 运行需要虚拟网卡的配置。它把 StarPanel 视为不可信的一方：
// 只接受下面几种固定请求，只运行内置哈希匹配的官方程序，也不读取 StarPanel 的数据卷。
//
//	GET  /state                 程序、虚拟网卡与各配置的状态
//	PUT  /program/{name}        写入官方程序，内容须与内置哈希一致
//	PUT  /networks              用给定的整组配置替换正在运行的配置
//	GET  /networks/{id}/logs    日志
//	GET  /networks/{id}/status  节点状态
type Agent struct {
	ctx    context.Context
	dir    string // 程序目录，只有 starpanel-net 能写
	runDir string // 运行配置，含密钥，应放在内存文件系统
	hashes map[string]string
	tun    func() error // 检查能否创建虚拟网卡

	opMu     sync.Mutex // 串行化改动，mu 只保护内存数据
	mu       sync.Mutex
	program  bool
	networks map[string]agentNetwork
}

type agentNetwork struct {
	hash string
	proc *process
}

// agentState 是 GET /state 的内容。
type agentState struct {
	Version  string                       `json:"version"`
	Program  bool                         `json:"program"`
	TunError string                       `json:"tun_error,omitempty"`
	Networks map[string]agentNetworkState `json:"networks"`
}

type agentNetworkState struct {
	Hash string    `json:"hash"`
	Run  RunStatus `json:"run"`
}

type agentNetworkSpec struct {
	ID   string `json:"id"`
	TOML string `json:"toml"`
}

const maxAgentBody = maxProfiles * (maxTOMLBytes*2 + 1024)

var profileID = regexp.MustCompile(`^[0-9a-f]{24}$`)

func configHash(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}

func newAgent(ctx context.Context, dir, runDir string, hashes map[string]string) (*Agent, error) {
	a := &Agent{ctx: ctx, dir: dir, runDir: runDir, hashes: hashes, tun: tunAvailable, networks: map[string]agentNetwork{}}
	for _, d := range []string{a.binDir(), runDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return nil, err
		}
	}
	a.program = a.verifyProgram() == nil
	return a, nil
}

func (a *Agent) binDir() string { return filepath.Join(a.dir, "bin", Version) }

func (a *Agent) verifyProgram() error {
	for name, want := range a.hashes {
		f, err := os.Open(filepath.Join(a.binDir(), name))
		if err != nil {
			return errors.New("尚未收到 EasyTier 程序")
		}
		hash := sha256.New()
		_, err = io.Copy(hash, f)
		f.Close()
		if err != nil {
			return err
		}
		if hex.EncodeToString(hash.Sum(nil)) != want {
			return fmt.Errorf("%s 校验失败，不是官方程序", name)
		}
	}
	return nil
}

func (a *Agent) state() agentState {
	s := agentState{Version: Version, Networks: map[string]agentNetworkState{}}
	if err := a.tun(); err != nil {
		s.TunError = err.Error()
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	s.Program = a.program
	for id, n := range a.networks {
		run, _ := n.proc.snapshot()
		s.Networks[id] = agentNetworkState{Hash: n.hash, Run: run}
	}
	return s
}

func (a *Agent) putProgram(name string, src io.Reader) error {
	want, ok := a.hashes[name]
	if !ok {
		return errors.New("未知程序")
	}
	a.opMu.Lock()
	defer a.opMu.Unlock()
	tmp, err := os.CreateTemp(a.binDir(), ".upload-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	hash := sha256.New()
	_, err = io.Copy(io.MultiWriter(tmp, hash), io.LimitReader(src, maxBinaryBytes+1))
	if err = errors.Join(err, tmp.Chmod(0o700), tmp.Close()); err != nil {
		return fmt.Errorf("保存程序失败: %w", err)
	}
	if hex.EncodeToString(hash.Sum(nil)) != want {
		return fmt.Errorf("%s 校验失败，不是官方程序", name)
	}
	if err := os.Rename(tmp.Name(), filepath.Join(a.binDir(), name)); err != nil {
		return err
	}
	ready := a.verifyProgram() == nil
	a.mu.Lock()
	a.program = ready
	a.mu.Unlock()
	if ready { // 清理旧版本
		entries, _ := os.ReadDir(filepath.Dir(a.binDir()))
		for _, e := range entries {
			if e.Name() != Version {
				_ = os.RemoveAll(filepath.Join(filepath.Dir(a.binDir()), e.Name()))
			}
		}
	}
	return nil
}

// apply 让正在运行的配置与 specs 一致；内容没有变化的配置不会重启。
func (a *Agent) apply(specs []agentNetworkSpec) error {
	if len(specs) > maxProfiles {
		return errors.New("配置过多")
	}
	want := map[string]string{}
	for _, s := range specs {
		if !profileID.MatchString(s.ID) {
			return errors.New("配置 ID 无效")
		}
		want[s.ID] = s.TOML
	}
	a.opMu.Lock()
	defer a.opMu.Unlock()
	a.mu.Lock()
	ready := a.program
	stale := map[string]agentNetwork{}
	for id, n := range a.networks {
		if text, ok := want[id]; ok && configHash(text) == n.hash {
			delete(want, id)
		} else {
			stale[id] = n
		}
	}
	a.mu.Unlock()
	if len(want) > 0 && !ready {
		return errors.New("尚未收到 EasyTier 程序")
	}
	var wg sync.WaitGroup
	for _, n := range stale {
		wg.Go(n.proc.stop)
	}
	wg.Wait()
	a.mu.Lock()
	for id := range stale {
		delete(a.networks, id)
	}
	a.mu.Unlock()
	for id := range stale {
		_ = os.Remove(a.runtimeFile(id))
	}
	for id, text := range want {
		n := agentNetwork{hash: configHash(text), proc: a.start(id, text)}
		a.mu.Lock()
		a.networks[id] = n
		a.mu.Unlock()
	}
	return nil
}

func (a *Agent) runtimeFile(id string) string { return filepath.Join(a.runDir, id+".toml") }

func (a *Agent) start(id, text string) *process {
	doc, err := parseDocument(text)
	if err == nil {
		err = doc.validate()
	}
	if err == nil && doc["file_logger"] != nil {
		// 日志文件的位置由配置决定，不允许以 root 身份写任意路径。
		err = errFileLogger
	}
	if err == nil {
		err = a.tun()
	}
	if err == nil {
		err = writeFileAtomic(a.runtimeFile(id), []byte(text))
	}
	if err != nil {
		return failedProcess(err)
	}
	return startProcess(a.ctx, a.binDir(), a.runtimeFile(id), doc.secrets(), a.verifyProgram)
}

func (a *Agent) proc(id string) *process {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.networks[id].proc
}

func (a *Agent) close() {
	a.opMu.Lock()
	defer a.opMu.Unlock()
	a.mu.Lock()
	defer a.mu.Unlock()
	var wg sync.WaitGroup
	for _, n := range a.networks {
		wg.Go(n.proc.stop)
	}
	wg.Wait()
	a.networks = map[string]agentNetwork{}
}

func (a *Agent) handler() http.Handler {
	mux := http.NewServeMux()
	reply := func(w http.ResponseWriter, value any, err error) {
		w.Header().Set("Content-Type", "application/json")
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			value = map[string]string{"error": err.Error()}
		}
		_ = json.NewEncoder(w).Encode(value)
	}
	mux.HandleFunc("GET /state", func(w http.ResponseWriter, _ *http.Request) { reply(w, a.state(), nil) })
	mux.HandleFunc("PUT /program/{name}", func(w http.ResponseWriter, r *http.Request) {
		reply(w, struct{}{}, a.putProgram(r.PathValue("name"), r.Body))
	})
	mux.HandleFunc("PUT /networks", func(w http.ResponseWriter, r *http.Request) {
		var specs []agentNetworkSpec
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxAgentBody)).Decode(&specs); err != nil {
			reply(w, nil, errors.New("请求内容无效"))
			return
		}
		reply(w, struct{}{}, a.apply(specs))
	})
	mux.HandleFunc("GET /networks/{id}/logs", func(w http.ResponseWriter, r *http.Request) {
		events := []Event{}
		if p := a.proc(r.PathValue("id")); p != nil {
			events, _ = p.events(r.Context())
		}
		reply(w, events, nil)
	})
	mux.HandleFunc("GET /networks/{id}/status", func(w http.ResponseWriter, r *http.Request) {
		p := a.proc(r.PathValue("id"))
		if p == nil {
			reply(w, nil, errRunning)
			return
		}
		status, err := p.network(r.Context())
		reply(w, status, err)
	})
	return mux
}

// ServeAgent 在 Unix socket 上提供服务，只接受 root 和 uid 用户的连接。
func ServeAgent(ctx context.Context, socket, dir, runDir string, uid int) error {
	asset, err := currentAsset()
	if err != nil {
		return err
	}
	runCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a, err := newAgent(runCtx, dir, runDir, map[string]string{coreName: asset.core, cliName: asset.cli})
	if err != nil {
		return err
	}
	defer a.close()
	if err := os.Remove(socket); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	l, err := net.Listen("unix", socket)
	if err != nil {
		return err
	}
	// 没有 CAP_CHOWN，不能把 socket 交给 StarPanel 的用户，因此放开文件权限，改为核对连接方的用户。
	if err := os.Chmod(socket, 0o666); err != nil {
		l.Close()
		return err
	}
	server := &http.Server{Handler: a.handler(), ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 30 * time.Second}
	stopped := context.AfterFunc(ctx, func() { server.Close() })
	defer stopped()
	if err := tunAvailable(); err != nil {
		log.Printf("虚拟网卡不可用：%v", err)
	}
	log.Printf("starpanel-net 已就绪：%s", socket)
	err = server.Serve(peerListener{l, []int{0, uid}})
	if ctx.Err() != nil {
		return nil
	}
	return err
}

type peerListener struct {
	net.Listener
	allowed []int
}

func (l peerListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if uid, err := peerUID(conn); err == nil && slices.Contains(l.allowed, uid) {
			return conn, nil
		}
		conn.Close()
	}
}

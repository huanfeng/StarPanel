package easytier

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"
)

const (
	agentPoll    = 3 * time.Second
	agentTimeout = 30 * time.Second // 停止进程最多需要 stopTimeout
)

var (
	errNoAgent    = errors.New("没有运行 starpanel-net 容器，无法创建虚拟网卡，启用方法见 README「EasyTier 组网」")
	errFileLogger = errors.New("以虚拟网卡方式运行时不支持 file_logger，请从配置中删除")
)

type agentClient struct{ http *http.Client }

func newAgentClient(socket string) *agentClient {
	return &agentClient{&http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "unix", socket)
		},
		IdleConnTimeout: 10 * time.Second,
	}}}
}

func (c *agentClient) do(ctx context.Context, method, path string, body io.Reader, out any) error {
	ctx, cancel := context.WithTimeout(ctx, agentTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, "http://starpanel-net"+path, body)
	if err != nil {
		return err
	}
	res, err := c.http.Do(req)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ECONNREFUSED) {
			return errNoAgent
		}
		return fmt.Errorf("连接 starpanel-net 失败: %w", err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		var failure struct {
			Error string `json:"error"`
		}
		_ = json.NewDecoder(io.LimitReader(res.Body, 64<<10)).Decode(&failure)
		if failure.Error == "" {
			failure.Error = "HTTP " + res.Status
		}
		return errors.New(failure.Error)
	}
	if out == nil {
		_, err = io.Copy(io.Discard, res.Body)
		return err
	}
	return json.NewDecoder(res.Body).Decode(out)
}

// ready 读取状态，并确认版本一致、可以创建虚拟网卡。
func (c *agentClient) ready(ctx context.Context) (agentState, error) {
	var s agentState
	if err := c.do(ctx, http.MethodGet, "/state", nil, &s); err != nil {
		return s, err
	}
	if s.Version != Version {
		return s, fmt.Errorf("starpanel-net 使用的 EasyTier 版本是 %s，需要 %s，请把两个容器更新到同一版本", s.Version, Version)
	}
	if s.TunError != "" {
		return s, errors.New("starpanel-net：" + s.TunError)
	}
	return s, nil
}

// remoteNetwork 是由 starpanel-net 运行的配置，状态由 syncAgent 更新。
type remoteNetwork struct {
	m    *Manager
	id   string
	toml string

	mu     sync.Mutex
	status RunStatus
}

func (r *remoteNetwork) snapshot() (RunStatus, string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.status, ""
}

func (r *remoteNetwork) set(s RunStatus) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.status = s
}

func (r *remoteNetwork) waiting(err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.status.State != StateBackoff {
		r.status.Since = time.Now()
	}
	r.status.State, r.status.Error = StateBackoff, err.Error()+"。恢复后会自动运行"
}

// stop 由 halt 在移除登记后调用，因此同步一次就会停止它。失败时由后台循环继续重试。
func (r *remoteNetwork) stop() {
	ctx, cancel := context.WithTimeout(context.Background(), agentTimeout)
	defer cancel()
	if r.m.syncAgent(ctx) != nil {
		r.m.kickAgent()
	}
}

func (r *remoteNetwork) events(ctx context.Context) ([]Event, error) {
	events := []Event{}
	err := r.m.agent.do(ctx, http.MethodGet, "/networks/"+r.id+"/logs", nil, &events)
	return events, err
}

func (r *remoteNetwork) network(ctx context.Context) (NetworkStatus, error) {
	var s NetworkStatus
	err := r.m.agent.do(ctx, http.MethodGet, "/networks/"+r.id+"/status", nil, &s)
	return s, err
}

func (m *Manager) kickAgent() {
	select {
	case m.agentKick <- struct{}{}:
	default:
	}
}

func (m *Manager) remotes() map[string]*remoteNetwork {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := map[string]*remoteNetwork{}
	for id, p := range m.running {
		if r, ok := p.(*remoteNetwork); ok {
			out[id] = r
		}
	}
	return out
}

// watchAgent 让 starpanel-net 与已启用的配置保持一致：它重启后配置会重新下发。
// 没有需要虚拟网卡的配置时只等待通知，不轮询。
func (m *Manager) watchAgent() {
	defer m.jobs.Done()
	for {
		err := m.syncAgent(m.ctx)
		var poll <-chan time.Time
		if len(m.remotes()) > 0 || (err != nil && !errors.Is(err, errNoAgent)) {
			poll = time.After(agentPoll)
		}
		select {
		case <-m.ctx.Done():
			return
		case <-m.agentKick:
		case <-poll:
		}
	}
}

func (m *Manager) syncAgent(ctx context.Context) error {
	m.agentMu.Lock()
	defer m.agentMu.Unlock()
	remotes := m.remotes()
	state, err := m.agent.ready(ctx)
	if err == nil && !state.matches(remotes) {
		if err = m.pushAgent(ctx, state, remotes); err == nil {
			state, err = m.agent.ready(ctx)
		}
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	for id, r := range remotes {
		if err != nil {
			r.waiting(err)
		} else {
			r.set(state.Networks[id].Run)
		}
	}
	return err
}

func (s agentState) matches(remotes map[string]*remoteNetwork) bool {
	if len(s.Networks) != len(remotes) {
		return false
	}
	for id, r := range remotes {
		if s.Networks[id].Hash != configHash(r.toml) {
			return false
		}
	}
	return true
}

func (m *Manager) pushAgent(ctx context.Context, state agentState, remotes map[string]*remoteNetwork) error {
	if !state.Program && len(remotes) > 0 {
		for _, name := range []string{coreName, cliName} {
			f, err := os.Open(filepath.Join(m.binDir(), name))
			if err != nil {
				return err
			}
			err = m.agent.do(ctx, http.MethodPut, "/program/"+name, f, nil)
			f.Close()
			if err != nil {
				return err
			}
		}
	}
	specs := make([]agentNetworkSpec, 0, len(remotes))
	for id, r := range remotes {
		specs = append(specs, agentNetworkSpec{ID: id, TOML: r.toml})
	}
	data, err := json.Marshal(specs)
	if err != nil {
		return err
	}
	return m.agent.do(ctx, http.MethodPut, "/networks", bytes.NewReader(data), nil)
}

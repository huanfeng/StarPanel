// Package easytier 管理 EasyTier 组网配置，并可托管运行官方的 easytier-core。
// 配置以 TOML 原文为准，表单只是常用字段的编辑入口。
package easytier

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	maxProfiles = 20
	maxHistory  = 10
	maxFile     = 32 << 20
)

var (
	ErrNotFound = errors.New("配置不存在")
	ErrConflict = errors.New("配置已在别处修改，请关闭后重新打开再编辑")
	errRunning  = errors.New("该配置没有在运行")
)

// Revision 是一次历史保存。
type Revision struct {
	At   time.Time `json:"at"`
	TOML string    `json:"toml"`
}

type profile struct {
	ID        string     `json:"id"`
	Name      string     `json:"name"`
	Enabled   bool       `json:"enabled"`
	TOML      string     `json:"toml"`
	Rev       int        `json:"rev"`
	UpdatedAt time.Time  `json:"updated_at"`
	History   []Revision `json:"history"`
	Entries   []string   `json:"entries,omitempty"` // 新设备连接本网络所用的入口地址
	Devices   []Device   `json:"devices,omitempty"`
}

type persisted struct {
	Mirror   string    `json:"mirror"`
	Proxy    string    `json:"proxy,omitempty"` // 下载所用代理的 ID
	Profiles []profile `json:"profiles"`
}

// View 是列表展示内容，不含密钥。
type View struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Enabled   bool      `json:"enabled"`
	Rev       int       `json:"rev"`
	UpdatedAt time.Time `json:"updated_at"`
	Summary   Form      `json:"summary"`
	SecretSet bool      `json:"secret_set"`
	Warnings  []string  `json:"warnings"`
	Run       RunStatus `json:"run"`
}

// Source 是配置原文与历史，仅在用户明确查看或编辑时返回密钥。
type Source struct {
	Name    string     `json:"name"`
	Rev     int        `json:"rev"`
	TOML    string     `json:"toml"`
	Form    Form       `json:"form"`
	History []Revision `json:"history"`
}

// Program 是 EasyTier 程序的安装状态。
type Program struct {
	Version     string `json:"version"`
	Installed   bool   `json:"installed"`
	Installing  bool   `json:"installing"`
	Done        int64  `json:"done"`
	Total       int64  `json:"total"`
	Error       string `json:"error,omitempty"`
	Mirror      string `json:"mirror"`
	Proxy       string `json:"proxy"`
	Asset       string `json:"asset"`
	URL         string `json:"url"`
	Unsupported string `json:"unsupported,omitempty"`
	TunError    string `json:"tun_error,omitempty"`
}

type Options struct {
	Path string // 配置文件
	Dir  string // 程序与运行时文件目录
	// Transport 按代理 ID 返回下载所用的 Transport，空 ID 表示不使用代理。
	Transport func(proxy string) (http.RoundTripper, error)
	// AgentSocket 是 starpanel-net 的 Unix socket。StarPanel 自身不能创建虚拟网卡时，由它运行相应配置。
	AgentSocket string
}

// instance 是一份正在运行的配置：process 在本进程下运行，remoteNetwork 由 starpanel-net 运行。
type instance interface {
	stop()
	snapshot() (RunStatus, string)
	events(ctx context.Context) ([]Event, error)
	network(ctx context.Context) (NetworkStatus, error)
}

type Manager struct {
	parent context.Context
	ctx    context.Context
	cancel context.CancelFunc
	opts   Options
	jobs   sync.WaitGroup

	// opMu 串行化会改动配置或启停进程的操作；mu 只保护内存数据，不在持有时等待进程。
	opMu    sync.Mutex
	mu      sync.Mutex
	saved   persisted
	running map[string]instance
	program Program
	closed  bool

	agent     *agentClient // 为 nil 时不使用 starpanel-net
	agentMu   sync.Mutex   // 串行化与 starpanel-net 的同步
	agentKick chan struct{}
}

func Open(ctx context.Context, opts Options) (*Manager, error) {
	if opts.Transport == nil {
		opts.Transport = func(string) (http.RoundTripper, error) { return http.DefaultTransport, nil }
	}
	m := &Manager{parent: ctx, opts: opts, running: map[string]instance{}, agentKick: make(chan struct{}, 1)}
	if opts.AgentSocket != "" && tunAvailable() != nil {
		m.agent = newAgentClient(opts.AgentSocket)
	}
	data, err := os.ReadFile(opts.Path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if err == nil {
		if err := json.Unmarshal(data, &m.saved); err != nil {
			return nil, fmt.Errorf("解析 EasyTier 配置: %w", err)
		}
	}
	m.ctx, m.cancel = context.WithCancel(ctx)
	m.program.Installed = m.installed()
	m.opMu.Lock()
	defer m.opMu.Unlock()
	for _, p := range m.saved.Profiles {
		if p.Enabled {
			m.launch(p)
		}
	}
	if m.agent != nil {
		m.jobs.Add(1)
		go m.watchAgent()
	}
	return m, nil
}

// Close 停止所有配置。StarPanel 自身退出（例如升级）时，starpanel-net 中的组网继续运行；关闭功能时才停止它们。
func (m *Manager) Close() {
	exiting := m.parent.Err() != nil
	m.cancel()
	m.opMu.Lock()
	m.mu.Lock()
	m.closed = true
	running := m.running
	m.running = map[string]instance{}
	m.mu.Unlock()
	var wg sync.WaitGroup
	for _, p := range running {
		if _, remote := p.(*remoteNetwork); !remote || !exiting {
			wg.Go(p.stop)
		}
	}
	wg.Wait()
	m.opMu.Unlock() // 安装收尾需要 opMu，必须先释放再等待
	m.jobs.Wait()
}

func (m *Manager) binDir() string { return filepath.Join(m.opts.Dir, "bin", Version) }

func (m *Manager) installed() bool {
	for _, name := range []string{coreName, cliName} {
		if info, err := os.Stat(filepath.Join(m.binDir(), name)); err != nil || !info.Mode().IsRegular() {
			return false
		}
	}
	return true
}

// ---- 程序安装 ----

func (m *Manager) Program() Program {
	tun := m.tunReady(m.ctx)
	m.mu.Lock()
	defer m.mu.Unlock()
	p := m.program
	p.Version, p.Mirror, p.Proxy = Version, m.saved.Mirror, m.saved.Proxy
	if tun != nil {
		p.TunError = tun.Error()
	}
	if a, err := currentAsset(); err != nil {
		p.Unsupported = err.Error()
	} else {
		p.Asset, p.URL = a.name, downloadURL(p.Mirror, a)
	}
	return p
}

// tunReady 检查能否运行需要虚拟网卡的配置。
func (m *Manager) tunReady(ctx context.Context) error {
	if m.agent == nil {
		return tunAvailable()
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	_, err := m.agent.ready(ctx)
	return err
}

// SetDownload 保存下载镜像与代理。
func (m *Manager) SetDownload(mirror, proxy string) error {
	mirror, err := normalizeMirror(mirror)
	if err != nil {
		return err
	}
	if _, err := m.opts.Transport(proxy); err != nil {
		return err
	}
	m.opMu.Lock()
	defer m.opMu.Unlock()
	return m.commit(func(p *persisted) { p.Mirror, p.Proxy = mirror, proxy })
}

func (m *Manager) beginInstall() (asset, persisted, error) {
	a, err := currentAsset()
	if err != nil {
		return a, persisted{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return a, persisted{}, errors.New("功能正在关闭")
	}
	if m.program.Installing {
		return a, persisted{}, errors.New("正在安装，请稍候")
	}
	if m.program.Installed {
		return a, persisted{}, errors.New("已经安装，无需重复安装")
	}
	m.program.Installing, m.program.Error, m.program.Done, m.program.Total = true, "", 0, 0
	m.jobs.Add(1)
	return a, m.saved, nil
}

func (m *Manager) finishInstall(err error) {
	m.mu.Lock()
	m.program.Installing = false
	if err != nil {
		m.program.Error = err.Error()
	} else {
		m.program.Installed = true
	}
	m.mu.Unlock()
	if err == nil {
		// 已启用但因程序未安装而没能运行的配置，现在补上。
		m.opMu.Lock()
		m.mu.Lock()
		profiles, closed := slices.Clone(m.saved.Profiles), m.closed
		m.mu.Unlock()
		for _, p := range profiles {
			if p.Enabled && !closed {
				m.halt(p.ID)
				m.launch(p)
			}
		}
		m.opMu.Unlock()
	}
	m.jobs.Done()
}

// Install 在后台下载并安装，进度通过 Program 查询。
func (m *Manager) Install() error {
	a, saved, err := m.beginInstall()
	if err != nil {
		return err
	}
	go func() {
		m.finishInstall(func() error {
			transport, err := m.opts.Transport(saved.Proxy)
			if err != nil {
				return err
			}
			client := &http.Client{Transport: transport, Timeout: downloadTimeout}
			body, err := download(m.ctx, client, downloadURL(saved.Mirror, a), func(done, total int64) {
				m.mu.Lock()
				m.program.Done, m.program.Total = done, total
				m.mu.Unlock()
			})
			if err != nil {
				return err
			}
			defer body.Close()
			return install(m.binDir(), a, body)
		}())
	}()
	return nil
}

// Upload 从用户上传的官方安装包安装，用于无法访问 GitHub 的环境。
func (m *Manager) Upload(src io.Reader) error {
	a, _, err := m.beginInstall()
	if err != nil {
		return err
	}
	err = install(m.binDir(), a, src)
	m.finishInstall(err)
	return err
}

// ---- 配置 ----

func (m *Manager) List() []View {
	m.mu.Lock()
	defer m.mu.Unlock()
	views := make([]View, 0, len(m.saved.Profiles))
	for _, p := range m.saved.Profiles {
		views = append(views, m.viewLocked(p))
	}
	return views
}

func (m *Manager) viewLocked(p profile) View {
	v := View{ID: p.ID, Name: p.Name, Enabled: p.Enabled, Rev: p.Rev, UpdatedAt: p.UpdatedAt, Warnings: []string{}, Run: RunStatus{State: StateStopped}}
	if doc, err := parseDocument(p.TOML); err == nil {
		v.Summary, v.Warnings = doc.form(), doc.warnings()
		v.SecretSet, v.Summary.NetworkSecret = v.Summary.NetworkSecret != "", ""
	}
	if proc := m.running[p.ID]; proc != nil {
		v.Run, _ = proc.snapshot()
	}
	return v
}

func (m *Manager) find(id string) (profile, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, p := range m.saved.Profiles {
		if p.ID == id {
			return p, nil
		}
	}
	return profile{}, ErrNotFound
}

func (m *Manager) view(id string) (View, error) {
	p, err := m.find(id)
	if err != nil {
		return View{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.viewLocked(p), nil
}

func (m *Manager) Source(id string, withSecrets bool) (Source, error) {
	p, err := m.find(id)
	if err != nil {
		return Source{}, err
	}
	s := Source{Name: p.Name, Rev: p.Rev, TOML: p.TOML, History: slices.Clone(p.History)}
	if s.History == nil {
		s.History = []Revision{}
	}
	if !withSecrets {
		s.TOML = maskTOML(s.TOML)
		for i := range s.History {
			s.History[i].TOML = maskTOML(s.History[i].TOML)
		}
	}
	s.Form, err = ParseForm(s.TOML)
	return s, err
}

func (m *Manager) Export(id, format string, withSecrets bool) (Export, error) {
	p, err := m.find(id)
	if err != nil {
		return Export{}, err
	}
	return exportConfig(p.TOML, format, withSecrets)
}

// Check 校验配置并返回提示。程序已安装时额外执行官方校验。
func (m *Manager) Check(ctx context.Context, text string) (Form, []string, error) {
	doc, err := parseDocument(text)
	if err != nil {
		return Form{}, nil, err
	}
	if err := doc.validate(); err != nil {
		return Form{}, nil, err
	}
	if m.installed() {
		if err := m.officialCheck(ctx, text, doc.secrets()); err != nil {
			return Form{}, nil, err
		}
	}
	return doc.form(), doc.warnings(), nil
}

// panicCause 提取官方校验崩溃时的真正原因：字段类型不对时 easytier-core 会 panic 而不是正常报错。
var panicCause = regexp.MustCompile(`panic info: .*?Error\((".*?[^\\]")`)

func (m *Manager) officialCheck(ctx context.Context, text string, secrets []string) error {
	if err := os.MkdirAll(m.opts.Dir, 0o700); err != nil {
		return err
	}
	// 用临时目录作为工作目录：崩溃时会在当前目录写日志文件。
	dir, err := os.MkdirTemp(m.opts.Dir, ".check-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	if err := os.WriteFile(filepath.Join(dir, "config.toml"), []byte(text), 0o600); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, filepath.Join(m.binDir(), coreName), "-c", "config.toml", "--check-config")
	cmd.Dir, cmd.Env, cmd.WaitDelay = dir, cleanEnv(), time.Second
	out, err := cmd.CombinedOutput()
	if err == nil {
		return nil
	}
	message := strings.TrimSpace(ansiCode.ReplaceAllString(string(out), ""))
	if found := panicCause.FindStringSubmatch(message); found != nil {
		if cause, err := strconv.Unquote(found[1]); err == nil {
			message = "字段类型不正确，" + strings.TrimSuffix(cause, ", line: 0, column: 0")
		}
	}
	for _, s := range secrets {
		message = strings.ReplaceAll(message, s, secretMask)
	}
	if len(message) > 500 {
		message = strings.ToValidUTF8(message[:500], "") + "…"
	}
	if message == "" {
		message = err.Error()
	}
	return errors.New("EasyTier 校验未通过：" + message)
}

func validName(name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" || utf8.RuneCountInString(name) > 40 || strings.ContainsAny(name, "\r\n\x00") {
		return "", errors.New("名称须为 1–40 个字符")
	}
	return name, nil
}

func (m *Manager) Create(ctx context.Context, name, text string) (View, error) {
	name, err := validName(name)
	if err != nil {
		return View{}, err
	}
	if _, _, err := m.Check(ctx, text); err != nil {
		return View{}, err
	}
	m.opMu.Lock()
	defer m.opMu.Unlock()
	m.mu.Lock()
	count := len(m.saved.Profiles)
	m.mu.Unlock()
	if count >= maxProfiles {
		return View{}, fmt.Errorf("最多保存 %d 份配置", maxProfiles)
	}
	var raw [12]byte
	_, _ = rand.Read(raw[:])
	p := profile{ID: hex.EncodeToString(raw[:]), Name: name, TOML: text, Rev: 1, UpdatedAt: time.Now()}
	if err := m.commit(func(s *persisted) { s.Profiles = append(s.Profiles, p) }); err != nil {
		return View{}, err
	}
	return m.view(p.ID)
}

// Update 保存新内容并把旧内容放进历史；正在运行的配置会用新内容重启。rev 用于发现并发修改。
func (m *Manager) Update(ctx context.Context, id string, rev int, name, text string) (View, error) {
	name, err := validName(name)
	if err != nil {
		return View{}, err
	}
	if _, _, err := m.Check(ctx, text); err != nil {
		return View{}, err
	}
	m.opMu.Lock()
	defer m.opMu.Unlock()
	p, err := m.find(id)
	if err != nil {
		return View{}, err
	}
	if p.Rev != rev {
		return View{}, ErrConflict
	}
	changed := p.TOML != text
	if changed {
		p.History = append([]Revision{{At: p.UpdatedAt, TOML: p.TOML}}, p.History...)
		p.History = p.History[:min(len(p.History), maxHistory)]
	}
	p.Name, p.TOML, p.Rev, p.UpdatedAt = name, text, p.Rev+1, time.Now()
	if err := m.replace(p); err != nil {
		return View{}, err
	}
	if changed && p.Enabled {
		m.halt(id)
		m.launch(p)
	}
	return m.view(id)
}

func (m *Manager) SetEnabled(id string, on bool) (View, error) {
	m.opMu.Lock()
	defer m.opMu.Unlock()
	p, err := m.find(id)
	if err != nil {
		return View{}, err
	}
	if on {
		needsTun, err := m.runnable(p)
		if err != nil {
			return View{}, err
		}
		if needsTun {
			if err := m.tunReady(m.ctx); err != nil {
				return View{}, fmt.Errorf("%w。可在配置中开启「免虚拟网卡」，或导出后在其他主机上运行", err)
			}
		}
	}
	p.Enabled = on
	if err := m.replace(p); err != nil {
		return View{}, err
	}
	m.halt(id)
	if on {
		m.launch(p)
	}
	return m.view(id)
}

func (m *Manager) Delete(id string) error {
	m.opMu.Lock()
	defer m.opMu.Unlock()
	if _, err := m.find(id); err != nil {
		return err
	}
	if err := m.commit(func(s *persisted) {
		s.Profiles = slices.DeleteFunc(s.Profiles, func(p profile) bool { return p.ID == id })
	}); err != nil {
		return err
	}
	m.halt(id)
	_ = os.Remove(m.runtimeFile(id))
	return nil
}

func (m *Manager) replace(p profile) error {
	return m.commit(func(s *persisted) {
		for i := range s.Profiles {
			if s.Profiles[i].ID == p.ID {
				s.Profiles[i] = p
			}
		}
	})
}

// commit 先写盘再更新内存，写盘失败时状态不变。调用方须持有 opMu。
func (m *Manager) commit(change func(*persisted)) error {
	m.mu.Lock()
	next := persisted{Mirror: m.saved.Mirror, Proxy: m.saved.Proxy, Profiles: slices.Clone(m.saved.Profiles)}
	m.mu.Unlock()
	change(&next)
	data, err := json.MarshalIndent(next, "", "  ")
	if err != nil {
		return err
	}
	if len(data) > maxFile {
		return errors.New("EasyTier 配置文件过大")
	}
	if err := writeFileAtomic(m.opts.Path, data); err != nil {
		return fmt.Errorf("保存 EasyTier 配置失败: %w", err)
	}
	m.mu.Lock()
	m.saved = next
	m.mu.Unlock()
	return nil
}

func writeFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".easytier-*") // 权限 0600
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = io.Copy(tmp, bytes.NewReader(data))
	if err = errors.Join(err, tmp.Sync(), tmp.Close()); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// ---- 运行 ----

func (m *Manager) runtimeFile(id string) string {
	return filepath.Join(m.opts.Dir, "run", id+".toml")
}

// runnable 检查启动条件，避免进程反复崩溃却看不出原因；同时返回是否需要虚拟网卡。
func (m *Manager) runnable(p profile) (needsTun bool, err error) {
	if _, err := currentAsset(); err != nil {
		return false, err
	}
	if !m.installed() {
		return false, errors.New("尚未安装 EasyTier 程序，请先下载安装")
	}
	doc, err := parseDocument(p.TOML)
	if err != nil {
		return false, err
	}
	if err := doc.validate(); err != nil {
		return false, err
	}
	needsTun = !doc.form().NoTun
	if needsTun && m.agent != nil && doc["file_logger"] != nil {
		return false, errFileLogger
	}
	return needsTun, nil
}

func (m *Manager) launch(p profile) {
	proc := m.start(p)
	m.mu.Lock()
	m.running[p.ID] = proc
	m.mu.Unlock()
	if _, remote := proc.(*remoteNetwork); remote {
		m.kickAgent()
	}
}

func (m *Manager) start(p profile) instance {
	needsTun, err := m.runnable(p)
	if err != nil {
		return failedProcess(err)
	}
	if needsTun && m.agent != nil {
		// 不要求 starpanel-net 此刻可用：两个容器的启动先后不定，连上后会自动下发。
		return &remoteNetwork{m: m, id: p.ID, toml: p.TOML, status: RunStatus{State: StateStarting, Since: time.Now()}}
	}
	if needsTun {
		if err := tunAvailable(); err != nil {
			return failedProcess(err)
		}
	}
	if err := writeFileAtomic(m.runtimeFile(p.ID), []byte(p.TOML)); err != nil {
		return failedProcess(fmt.Errorf("写入运行配置失败: %w", err))
	}
	doc, _ := parseDocument(p.TOML)
	return startProcess(m.ctx, m.binDir(), m.runtimeFile(p.ID), doc.secrets(), nil)
}

func (m *Manager) halt(id string) {
	m.mu.Lock()
	proc := m.running[id]
	delete(m.running, id)
	m.mu.Unlock()
	if proc != nil {
		proc.stop()
	}
}

func (m *Manager) Logs(ctx context.Context, id string) ([]Event, error) {
	if _, err := m.find(id); err != nil {
		return nil, err
	}
	m.mu.Lock()
	proc := m.running[id]
	m.mu.Unlock()
	if proc == nil {
		return []Event{}, nil
	}
	return proc.events(ctx)
}

// NetworkStatus 是 easytier-cli 返回的实时状态，字段沿用其 JSON 输出。
type NetworkStatus struct {
	Peers      json.RawMessage `json:"peers"`
	Routes     json.RawMessage `json:"routes"`
	Connectors json.RawMessage `json:"connectors"`
}

func (m *Manager) Status(ctx context.Context, id string) (NetworkStatus, error) {
	if _, err := m.find(id); err != nil {
		return NetworkStatus{}, err
	}
	m.mu.Lock()
	proc := m.running[id]
	m.mu.Unlock()
	if proc == nil {
		return NetworkStatus{}, errRunning
	}
	return proc.network(ctx)
}

func (p *process) network(ctx context.Context) (NetworkStatus, error) {
	state, rpc := p.snapshot()
	if state.State != StateRunning || rpc == "" {
		return NetworkStatus{}, errRunning
	}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	var out NetworkStatus
	var wg sync.WaitGroup
	errs := make([]error, 3)
	for i, q := range []struct {
		name string
		to   *json.RawMessage
	}{{"peer", &out.Peers}, {"route", &out.Routes}, {"connector", &out.Connectors}} {
		wg.Go(func() {
			cmd := exec.CommandContext(ctx, filepath.Join(p.binDir, cliName), "-p", rpc, "-o", "json", q.name)
			cmd.Env, cmd.WaitDelay = cleanEnv(), time.Second
			data, err := cmd.Output()
			if err == nil && !json.Valid(data) {
				err = errors.New("返回内容不是 JSON")
			}
			if err != nil {
				errs[i] = fmt.Errorf("读取 EasyTier 状态失败: %w", err)
				return
			}
			*q.to = data
		})
	}
	wg.Wait()
	return out, errors.Join(errs...)
}

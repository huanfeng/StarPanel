package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sync"

	"starpanel/internal/acme"
	"starpanel/internal/ddns"
	"starpanel/internal/easytier"
	"starpanel/internal/proxy"
	"starpanel/internal/rules"
)

// 功能开关：关闭的功能不创建管理器，因而没有协程、监听或定时器；
// 配置数据保留在磁盘上，重新打开时原样恢复。
const (
	featureRules    = "rules"
	featureDDNS     = "ddns"
	featureProxy    = "proxy"
	featureACME     = "acme"
	featureEasyTier = "easytier"
)

type featureInfo struct {
	Name    string `json:"name"`
	Label   string `json:"label"`
	Enabled bool   `json:"enabled"`
	Default bool   `json:"default"`
}

var featureOrder = []featureInfo{
	{Name: featureRules, Label: "穿透与转发", Default: true}, // 沿用升级前的行为
	{Name: featureDDNS, Label: "动态域名"},
	{Name: featureProxy, Label: "反向代理"},
	{Name: featureACME, Label: "ACME 自动证书"},
	{Name: featureEasyTier, Label: "EasyTier 组网"},
}

var errFeatureUnknown = errors.New("未知功能")

type featureHub struct {
	path     string
	mu       sync.Mutex // 串行化开关切换
	flagsMu  sync.RWMutex
	flags    map[string]bool
	starters map[string]func() (stop func(), err error)
	stops    map[string]func()
}

func openFeatureHub(path string) (*featureHub, error) {
	h := &featureHub{path: path, flags: map[string]bool{}, starters: map[string]func() (func(), error){}, stops: map[string]func(){}}
	for _, f := range featureOrder {
		h.flags[f.Name] = f.Default
	}
	if path == "" {
		return h, nil
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return h, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read features: %w", err)
	}
	var saved map[string]bool
	if err := json.Unmarshal(data, &saved); err != nil {
		return nil, fmt.Errorf("parse features: %w", err)
	}
	for name, on := range saved {
		if _, known := h.flags[name]; known {
			h.flags[name] = on
		}
	}
	return h, nil
}

// Register 注册功能的启动函数。启动函数在功能打开时调用，返回的 stop 在关闭时调用。
func (h *featureHub) Register(name string, start func() (func(), error)) {
	h.starters[name] = start
}

func (h *featureHub) Enabled(name string) bool {
	h.flagsMu.RLock()
	defer h.flagsMu.RUnlock()
	return h.flags[name]
}

func (h *featureHub) List() []featureInfo {
	h.flagsMu.RLock()
	defer h.flagsMu.RUnlock()
	result := make([]featureInfo, len(featureOrder))
	for i, f := range featureOrder {
		f.Enabled = h.flags[f.Name]
		result[i] = f
	}
	return result
}

// StartEnabled 在进程启动时启动所有已开启的功能。
func (h *featureHub) StartEnabled() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, f := range featureOrder {
		if !h.Enabled(f.Name) || h.starters[f.Name] == nil {
			continue
		}
		stop, err := h.starters[f.Name]()
		if err != nil {
			h.CloseLocked()
			return fmt.Errorf("start %s: %w", f.Name, err)
		}
		h.stops[f.Name] = stop
	}
	return nil
}

// Set 立即启动或停止功能并持久化。启动失败时保持原状态。
func (h *featureHub) Set(name string, on bool) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	starter, known := h.starters[name]
	if !known {
		return errFeatureUnknown
	}
	if h.Enabled(name) == on {
		return nil
	}
	if on {
		stop, err := starter()
		if err != nil {
			return err
		}
		h.stops[name] = stop
	} else if stop := h.stops[name]; stop != nil {
		stop()
		delete(h.stops, name)
	}
	h.flagsMu.Lock()
	h.flags[name] = on
	snapshot := make(map[string]bool, len(h.flags))
	for k, v := range h.flags {
		snapshot[k] = v
	}
	h.flagsMu.Unlock()
	return h.persist(snapshot)
}

func (h *featureHub) persist(flags map[string]bool) error {
	if h.path == "" {
		return nil
	}
	data, _ := json.MarshalIndent(flags, "", "  ")
	tmp, err := os.CreateTemp(filepath.Dir(h.path), ".features-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(append(data, '\n')); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), h.path)
}

// Close 按启动的相反顺序停止所有功能。
func (h *featureHub) Close() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.CloseLocked()
}

func (h *featureHub) CloseLocked() {
	for i := len(featureOrder) - 1; i >= 0; i-- {
		name := featureOrder[i].Name
		if stop := h.stops[name]; stop != nil {
			stop()
			delete(h.stops, name)
		}
	}
}

// ---- 管理器的带锁取用：功能关闭时返回 nil ----

func (a *webApp) rulesM() *rules.Manager {
	a.featMu.RLock()
	defer a.featMu.RUnlock()
	return a.rules
}

func (a *webApp) ddnsM() *ddns.Manager {
	a.featMu.RLock()
	defer a.featMu.RUnlock()
	return a.ddns
}

func (a *webApp) proxyM() *proxy.Manager {
	a.featMu.RLock()
	defer a.featMu.RUnlock()
	return a.proxy
}

// featureOff 回复"功能未启用"。GET 列表类接口用 200 + enabled:false 让页面渲染空态。
func featureOff(w http.ResponseWriter) {
	writeRuleJSON(w, http.StatusConflict, map[string]any{"error": "该功能未启用，请先打开页面顶部的功能开关", "disabled": true})
}

func (a *webApp) featureRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/features", func(w http.ResponseWriter, _ *http.Request) {
		writeRuleJSON(w, http.StatusOK, map[string]any{"csrf": a.csrf, "features": a.featureList()})
	})
	mux.HandleFunc("PUT /api/features/{name}", func(w http.ResponseWriter, r *http.Request) {
		if !a.allowMutation(w, r) {
			return
		}
		var body struct {
			Enabled *bool `json:"enabled"`
		}
		if !decodeWebJSON(w, r, &body) || body.Enabled == nil {
			writeRuleJSON(w, http.StatusBadRequest, map[string]string{"error": "请求内容无效"})
			return
		}
		if err := a.features.Set(r.PathValue("name"), *body.Enabled); err != nil {
			status := http.StatusInternalServerError
			if errors.Is(err, errFeatureUnknown) {
				status = http.StatusNotFound
			}
			writeRuleJSON(w, status, map[string]string{"error": err.Error()})
			return
		}
		writeRuleJSON(w, http.StatusOK, map[string]any{"features": a.featureList()})
	})
}

// featureView 在开关状态之外附带正在运行的条目数（已启用的规则、任务、站点、证书），
// 页面据此在关闭功能前提示会中断哪些服务。
type featureView struct {
	featureInfo
	Active int `json:"active"`
}

func (a *webApp) featureList() []featureView {
	infos := a.features.List()
	views := make([]featureView, len(infos))
	for i, f := range infos {
		views[i] = featureView{featureInfo: f, Active: a.activeItems(f.Name)}
	}
	return views
}

func (a *webApp) activeItems(feature string) int {
	count := 0
	switch feature {
	case featureRules:
		if m := a.rulesM(); m != nil {
			for _, v := range m.List() {
				if v.Rule.Enabled {
					count++
				}
			}
		}
	case featureDDNS:
		if m := a.ddnsM(); m != nil {
			for _, v := range m.List() {
				if v.Task.Enabled {
					count++
				}
			}
		}
	case featureProxy:
		if m := a.proxyM(); m != nil {
			for _, v := range m.List() {
				if v.Site.Enabled {
					count++
				}
			}
		}
	case featureACME:
		if m := a.acmeM(); m != nil {
			for _, v := range m.List() {
				if v.Cert.Enabled {
					count++
				}
			}
		}
	case featureEasyTier:
		if m := a.easytierM(); m != nil {
			for _, v := range m.List() {
				if v.Enabled {
					count++
				}
			}
		}
	}
	return count
}

// registerFeatures 把各管理器的创建与销毁接入开关中心。
func (a *webApp) registerFeatures(ctx context.Context, ruleOpts rules.Options, base string) {
	swap := func(set func()) {
		a.featMu.Lock()
		set()
		a.featMu.Unlock()
	}
	a.features.Register(featureRules, func() (func(), error) {
		m, err := rules.Open(ctx, ruleOpts)
		if err != nil {
			return nil, fmt.Errorf("load rules: %w", err)
		}
		swap(func() { a.rules = m })
		return func() { swap(func() { a.rules = nil }); m.Close() }, nil
	})
	a.features.Register(featureDDNS, func() (func(), error) {
		m, err := ddns.Open(ctx, ddns.Options{Path: base + ".ddns.json", Rules: a.ddnsRuleEndpoints})
		if err != nil {
			return nil, fmt.Errorf("load ddns: %w", err)
		}
		swap(func() { a.ddns = m })
		return func() { swap(func() { a.ddns = nil }); m.Close() }, nil
	})
	a.features.Register(featureProxy, func() (func(), error) {
		m, err := proxy.Open(ctx, proxy.Options{Path: base + ".proxy.json", Certs: acmeCerts{a}, ACMEChallenge: a.acmeChallenge})
		if err != nil {
			return nil, fmt.Errorf("load proxy: %w", err)
		}
		swap(func() { a.proxy = m })
		return func() { swap(func() { a.proxy = nil }); m.Close() }, nil
	})
	a.features.Register(featureACME, func() (func(), error) {
		m, err := acme.Open(ctx, acme.Options{Dir: base + ".acme", ConfigPath: base + ".acme.json"})
		if err != nil {
			return nil, fmt.Errorf("load acme: %w", err)
		}
		swap(func() { a.acme = m })
		return func() { swap(func() { a.acme = nil }); m.Close() }, nil
	})
	a.features.Register(featureEasyTier, func() (func(), error) {
		m, err := easytier.Open(ctx, easytier.Options{Path: base + ".easytier.json", Dir: base + ".easytier", Transport: a.outbound.Transport, AgentSocket: a.netSocket})
		if err != nil {
			return nil, fmt.Errorf("load easytier: %w", err)
		}
		swap(func() { a.easytier = m })
		return func() { swap(func() { a.easytier = nil }); m.Close() }, nil
	})
}

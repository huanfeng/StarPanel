// Package sysstat 采集 StarPanel 进程自身的资源占用（CPU、内存、协程、文件描述符等），
// 定时采样并在内存里保留最近一段历史，供「运行状态」页评估性能。
//
// 采样只读取进程计数器和 /proc 文件，单次耗时在微秒级；默认每 5 秒一次、保留 1 小时（720 个点）。
package sysstat

import (
	"context"
	"os"
	"runtime"
	"runtime/debug"
	"runtime/metrics"
	"sync"
	"time"
)

const (
	DefaultInterval = 5 * time.Second
	DefaultHistory  = 720
)

// Activity 是应用层的负载：转发中的连接数和累计收发字节，由调用方汇总各功能提供。
type Activity struct {
	Connections int64
	BytesIn     uint64
	BytesOut    uint64
}

// Sample 是一次采样。CPU 为进程 CPU 占用，100 表示占满一个核心（与 top 一致）。
type Sample struct {
	At          time.Time `json:"at"`
	CPU         float64   `json:"cpu"`
	RSS         uint64    `json:"rss,omitempty"`
	Heap        uint64    `json:"heap"`
	GoMemory    uint64    `json:"go_memory"`
	Goroutines  int       `json:"goroutines"`
	FDs         int       `json:"fds,omitempty"`
	Connections int64     `json:"connections"`
	// InRate / OutRate 是两次采样间的转发吞吐（字节/秒）。
	InRate  float64 `json:"in_rate"`
	OutRate float64 `json:"out_rate"`
}

// Process 是进程的详细信息（当前值）。
type Process struct {
	PID        int     `json:"pid"`
	CPUSeconds float64 `json:"cpu_seconds"`
	RSS        uint64  `json:"rss,omitempty"`
	PeakRSS    uint64  `json:"peak_rss,omitempty"`
	Threads    int     `json:"threads,omitempty"`
	FDs        int     `json:"fds,omitempty"`
	FDLimit    uint64  `json:"fd_limit,omitempty"`
}

// GoRuntime 是 Go 运行时的内存与调度信息。
type GoRuntime struct {
	Version    string `json:"version"`
	GOMAXPROCS int    `json:"gomaxprocs"`
	Goroutines int    `json:"goroutines"`
	// Memory 是 Go 运行时向系统申请的内存总量（近似 Go 部分的常驻内存）。
	Memory       uint64  `json:"memory"`
	HeapInUse    uint64  `json:"heap_in_use"`
	HeapObjects  uint64  `json:"heap_objects"`
	HeapGoal     uint64  `json:"heap_goal"`
	Stacks       uint64  `json:"stacks"`
	GCCycles     uint64  `json:"gc_cycles"`
	GCPauseP99MS float64 `json:"gc_pause_p99_ms"`
	GCCPUPercent float64 `json:"gc_cpu_percent"`
	MemoryLimit  int64   `json:"memory_limit,omitempty"`
}

// Host 是宿主或容器的环境信息，取不到的字段省略。
type Host struct {
	OS       string     `json:"os"`
	Arch     string     `json:"arch"`
	CPUs     int        `json:"cpus"`
	Load     [3]float64 `json:"load,omitzero"`
	MemTotal uint64     `json:"mem_total,omitempty"`
	MemAvail uint64     `json:"mem_available,omitempty"`
	// 容器（cgroup v2）的内存上限与用量、CPU 配额（核数）；未设上限时省略。
	CgroupMemLimit uint64  `json:"cgroup_mem_limit,omitempty"`
	CgroupMemUsage uint64  `json:"cgroup_mem_usage,omitempty"`
	CgroupCPUs     float64 `json:"cgroup_cpus,omitempty"`
}

// Snapshot 是 /api/system 返回的全部内容。
type Snapshot struct {
	Started  time.Time     `json:"started"`
	Interval time.Duration `json:"interval_ms"`
	Current  Sample        `json:"current"`
	History  []Sample      `json:"history"`
	Process  Process       `json:"process"`
	Runtime  GoRuntime     `json:"runtime"`
	Host     Host          `json:"host"`
}

// Sampler 定时采样并保留最近的历史。
type Sampler struct {
	interval time.Duration
	activity func() Activity
	started  time.Time

	mu      sync.Mutex
	history []Sample // 环形缓冲
	next    int
	full    bool
	last    struct {
		at       time.Time
		cpu      float64
		in, out  uint64
		hasCount bool
	}
}

// New 创建采样器；activity 可为 nil。
func New(interval time.Duration, size int, activity func() Activity) *Sampler {
	if interval <= 0 {
		interval = DefaultInterval
	}
	if size <= 0 {
		size = DefaultHistory
	}
	return &Sampler{interval: interval, activity: activity, started: time.Now(), history: make([]Sample, size)}
}

// Run 立即采样一次，之后按间隔采样，直到 ctx 结束。
func (s *Sampler) Run(ctx context.Context) {
	s.sample(time.Now())
	ticker := time.NewTicker(s.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			s.sample(now)
		}
	}
}

func (s *Sampler) sample(now time.Time) {
	cpu := processCPUSeconds()
	var act Activity
	if s.activity != nil {
		act = s.activity()
	}
	mem := readMemory()
	sample := Sample{
		At: now.UTC(), RSS: residentBytes(), Heap: mem.heapInUse, GoMemory: mem.total,
		Goroutines: runtime.NumGoroutine(), FDs: openFDs(), Connections: act.Connections,
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.last.at.IsZero() {
		if elapsed := now.Sub(s.last.at).Seconds(); elapsed > 0 {
			sample.CPU = max(0, (cpu-s.last.cpu)/elapsed*100)
			// 计数器在规则重启时归零，此时这一段的吞吐记为 0，而不是负数。
			if s.last.hasCount && act.BytesIn >= s.last.in && act.BytesOut >= s.last.out {
				sample.InRate = float64(act.BytesIn-s.last.in) / elapsed
				sample.OutRate = float64(act.BytesOut-s.last.out) / elapsed
			}
		}
	}
	s.last.at, s.last.cpu, s.last.in, s.last.out, s.last.hasCount = now, cpu, act.BytesIn, act.BytesOut, true
	s.history[s.next] = sample
	s.next = (s.next + 1) % len(s.history)
	if s.next == 0 {
		s.full = true
	}
}

// Snapshot 返回当前值、历史和详细信息。
func (s *Sampler) Snapshot() Snapshot {
	s.mu.Lock()
	var history []Sample
	if s.full {
		history = append(append(history, s.history[s.next:]...), s.history[:s.next]...)
	} else {
		history = append(history, s.history[:s.next]...)
	}
	s.mu.Unlock()
	snap := Snapshot{Started: s.started.UTC(), Interval: s.interval / time.Millisecond, History: history,
		Process: readProcess(), Runtime: readRuntime(), Host: readHost()}
	if len(history) > 0 {
		snap.Current = history[len(history)-1]
	}
	return snap
}

type memory struct {
	total, heapInUse, heapObjects, heapGoal, stacks, gcCycles uint64
	pauseP99, gcCPU                                           float64
}

var memoryMetrics = []string{
	"/memory/classes/total:bytes",
	"/memory/classes/heap/objects:bytes",
	"/memory/classes/heap/unused:bytes",
	"/gc/heap/objects:objects",
	"/gc/heap/goal:bytes",
	"/memory/classes/heap/stacks:bytes",
	"/gc/cycles/total:gc-cycles",
	"/sched/pauses/total/gc:seconds",
	"/cpu/classes/gc/total:cpu-seconds",
	"/cpu/classes/total:cpu-seconds",
}

func readMemory() memory {
	samples := make([]metrics.Sample, len(memoryMetrics))
	for i, name := range memoryMetrics {
		samples[i].Name = name
	}
	metrics.Read(samples)
	u := func(i int) uint64 {
		if samples[i].Value.Kind() == metrics.KindUint64 {
			return samples[i].Value.Uint64()
		}
		return 0
	}
	f := func(i int) float64 {
		if samples[i].Value.Kind() == metrics.KindFloat64 {
			return samples[i].Value.Float64()
		}
		return 0
	}
	m := memory{total: u(0), heapInUse: u(1) + u(2), heapObjects: u(3), heapGoal: u(4), stacks: u(5), gcCycles: u(6)}
	if samples[7].Value.Kind() == metrics.KindFloat64Histogram {
		m.pauseP99 = quantile(samples[7].Value.Float64Histogram(), 0.99)
	}
	if total := f(9); total > 0 {
		m.gcCPU = f(8) / total * 100
	}
	return m
}

func quantile(h *metrics.Float64Histogram, q float64) float64 {
	var total uint64
	for _, c := range h.Counts {
		total += c
	}
	if total == 0 {
		return 0
	}
	want := uint64(float64(total) * q)
	var seen uint64
	for i, c := range h.Counts {
		seen += c
		if seen >= want && seen > 0 {
			upper := h.Buckets[i+1]
			if upper > 1e9 { // 最后一个桶的上界是 +Inf
				upper = h.Buckets[i]
			}
			return upper
		}
	}
	return 0
}

func readRuntime() GoRuntime {
	m := readMemory()
	limit := debug.SetMemoryLimit(-1)
	if limit == 1<<63-1 {
		limit = 0
	}
	return GoRuntime{
		Version: runtime.Version(), GOMAXPROCS: runtime.GOMAXPROCS(0), Goroutines: runtime.NumGoroutine(),
		Memory: m.total, HeapInUse: m.heapInUse, HeapObjects: m.heapObjects, HeapGoal: m.heapGoal, Stacks: m.stacks,
		GCCycles: m.gcCycles, GCPauseP99MS: m.pauseP99 * 1000, GCCPUPercent: m.gcCPU, MemoryLimit: limit,
	}
}

func readProcess() Process {
	p := Process{PID: os.Getpid(), CPUSeconds: processCPUSeconds(), RSS: residentBytes(), FDs: openFDs(), FDLimit: fdLimit()}
	p.PeakRSS, p.Threads = peakAndThreads()
	return p
}

func readHost() Host {
	h := Host{OS: runtime.GOOS, Arch: runtime.GOARCH, CPUs: runtime.NumCPU()}
	fillHost(&h)
	return h
}

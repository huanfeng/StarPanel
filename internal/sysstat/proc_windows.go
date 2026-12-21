package sysstat

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

func processCPUSeconds() float64 {
	var creation, exit, kernel, user windows.Filetime
	if windows.GetProcessTimes(windows.CurrentProcess(), &creation, &exit, &kernel, &user) != nil {
		return 0
	}
	ticks := func(t windows.Filetime) float64 {
		return float64(uint64(t.HighDateTime)<<32|uint64(t.LowDateTime)) / 1e7
	}
	return ticks(kernel) + ticks(user)
}

// processMemoryCounters 对应 Win32 的 PROCESS_MEMORY_COUNTERS。
type processMemoryCounters struct {
	CB                         uint32
	PageFaultCount             uint32
	PeakWorkingSetSize         uintptr
	WorkingSetSize             uintptr
	QuotaPeakPagedPoolUsage    uintptr
	QuotaPagedPoolUsage        uintptr
	QuotaPeakNonPagedPoolUsage uintptr
	QuotaNonPagedPoolUsage     uintptr
	PagefileUsage              uintptr
	PeakPagefileUsage          uintptr
}

var procGetProcessMemoryInfo = windows.NewLazySystemDLL("psapi.dll").NewProc("GetProcessMemoryInfo")

func memoryCounters() (processMemoryCounters, bool) {
	var c processMemoryCounters
	c.CB = uint32(unsafe.Sizeof(c))
	r, _, _ := procGetProcessMemoryInfo.Call(uintptr(windows.CurrentProcess()), uintptr(unsafe.Pointer(&c)), uintptr(c.CB))
	return c, r != 0
}

func residentBytes() uint64 {
	c, ok := memoryCounters()
	if !ok {
		return 0
	}
	return uint64(c.WorkingSetSize)
}

func peakAndThreads() (uint64, int) {
	c, ok := memoryCounters()
	if !ok {
		return 0, 0
	}
	return uint64(c.PeakWorkingSetSize), 0
}

func openFDs() int     { return 0 }
func fdLimit() uint64  { return 0 }
func fillHost(h *Host) {}

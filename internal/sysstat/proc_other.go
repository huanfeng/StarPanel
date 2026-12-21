//go:build !linux && !windows

package sysstat

import "syscall"

func processCPUSeconds() float64 {
	var ru syscall.Rusage
	if syscall.Getrusage(syscall.RUSAGE_SELF, &ru) != nil {
		return 0
	}
	return float64(ru.Utime.Sec) + float64(ru.Utime.Usec)/1e6 + float64(ru.Stime.Sec) + float64(ru.Stime.Usec)/1e6
}

func residentBytes() uint64         { return 0 }
func peakAndThreads() (uint64, int) { return 0, 0 }
func openFDs() int                  { return 0 }
func fdLimit() uint64               { return 0 }
func fillHost(h *Host)              {}

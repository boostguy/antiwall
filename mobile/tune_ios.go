//go:build ios

package mobile

import (
	"runtime/debug"
	"sync"
)

var tuneOnce sync.Once

// applyPlatformTuning configures Go's GC to stay comfortably below iOS's strict
// 50 MiB NEPacketTunnelProvider memory limit.
func applyPlatformTuning() {
	tuneOnce.Do(func() {
		debug.SetMemoryLimit(30 << 20)
		debug.SetGCPercent(20)
	})
}

func platformTCPBufSize() int {
	return 256 << 10
}

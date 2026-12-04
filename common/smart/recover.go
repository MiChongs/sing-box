package smart

import (
	"fmt"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/log"
)

// panicLogInterval bounds how often one site logs a recovered panic; a bug on
// the connection path would otherwise log once per connection.
const panicLogInterval = time.Minute

var (
	recoveredPanics atomic.Uint64
	panicLog        struct {
		access sync.Mutex
		last   map[string]time.Time
	}
)

// Recover keeps a panic in Smart's own logic from ending the process: a group
// that crashes takes the whole device off the network when it carries an eBPF
// or TUN inbound. Defer it directly at the top of a goroutine; the goroutine
// ends, the error is logged with its stack, and the process keeps running.
func Recover(site string) {
	if value := recover(); value != nil {
		ReportPanic(site, value)
	}
}

// ReportPanic records a panic recovered by the caller, which degrades the
// operation that failed instead of crashing.
func ReportPanic(site string, value any) {
	recoveredPanics.Add(1)
	now := time.Now()
	panicLog.access.Lock()
	if panicLog.last == nil {
		panicLog.last = make(map[string]time.Time)
	}
	last, logged := panicLog.last[site]
	suppressed := logged && now.Sub(last) < panicLogInterval
	if !suppressed {
		panicLog.last[site] = now
	}
	panicLog.access.Unlock()
	if suppressed {
		return
	}
	// fmt keeps an arbitrary panic value from tripping the log formatter.
	log.Error(fmt.Sprintf("smart: recovered from a panic in %s (please report this bug): %v\n%s", site, value, debug.Stack()))
}

// RecoveredPanics counts the panics recovered since start.
func RecoveredPanics() uint64 {
	return recoveredPanics.Load()
}

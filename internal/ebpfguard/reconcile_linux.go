//go:build with_ebpf && (linux || android)

package ebpfguard

import (
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
)

// enabled is set by Enable. Library builds (libbox) and tests that drive an
// inbound directly leave it unset; they still get the reclaim each sing-ebpf
// backend runs on its own resource when it starts.
var enabled atomic.Bool

// reconciled is what this process has already reconciled.
var reconciled memo

// Enable lets this process reconcile. The sing-box executable calls it first
// thing in main.
func Enable() {
	enabled.Store(true)
}

// ReconcileCgroup removes the interception programs that owners no longer alive
// left attached to the cgroup, the cgroup v2 root for an empty path. Call it
// before attaching to the cgroup.
func ReconcileCgroup(path string) error {
	return reconcile(kindCgroup, cleanCgroupPath(path))
}

// ReconcileTC removes the clsact filters that TC data planes no longer alive
// left on any interface. Call it before preparing a TC data plane.
func ReconcileTC() error {
	return reconcile(kindTC, "")
}

// ReconcileRoutes removes the redirect prefix routes that no live route set
// uses. Call it before installing redirect routes.
func ReconcileRoutes() error {
	return reconcile(kindRoutes, "")
}

// ReconcileLocalnet restores route_localnet on the interfaces where packet
// rewrite data planes no longer alive enabled it. Call it before attaching
// packet rewrite.
func ReconcileLocalnet() error {
	return reconcile(kindLocalnet, "")
}

func reconcile(k kind, argument string) error {
	if !enabled.Load() {
		return nil
	}
	return reconciled.settle(k, argument)
}

func cleanCgroupPath(path string) string {
	if path == "" {
		return ""
	}
	return filepath.Clean(path)
}

// memo records what has been reconciled: a bit for each kind that has no
// argument, and the cgroups, of which a process nearly always uses one. That is
// a word and a short slice, where a set of strings would allocate per entry.
type memo struct {
	access  sync.Mutex
	kinds   uint8
	cgroups []string
}

// settle reclaims a kind once. A success is recorded and never repeated; a
// failure is not recorded, so the next inbound that starts tries again. Holding
// the lock across the reclaim makes a concurrent caller wait for it, which it
// has to anyway before creating state of the same kind.
func (m *memo) settle(k kind, argument string) error {
	m.access.Lock()
	defer m.access.Unlock()
	if m.contains(k, argument) {
		return nil
	}
	if err := reclaim(k, argument); err != nil {
		return err
	}
	m.add(k, argument)
	return nil
}

func (m *memo) contains(k kind, argument string) bool {
	if k == kindCgroup {
		return slices.Contains(m.cgroups, argument)
	}
	return m.kinds&(1<<k) != 0
}

func (m *memo) add(k kind, argument string) {
	if k == kindCgroup {
		m.cgroups = append(m.cgroups, argument)
		return
	}
	m.kinds |= 1 << k
}

// reset forgets everything, for tests.
func (m *memo) reset() {
	m.access.Lock()
	defer m.access.Unlock()
	m.kinds = 0
	m.cgroups = nil
}

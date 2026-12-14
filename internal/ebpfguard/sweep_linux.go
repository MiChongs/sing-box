//go:build with_ebpf && (linux || android)

package ebpfguard

import (
	commonEBPF "github.com/MiChongs/sing-ebpf"
	E "github.com/sagernet/sing/common/exceptions"
)

// detectCgroup2Root finds the cgroup v2 root. Tests replace it.
var detectCgroup2Root = commonEBPF.DetectCgroup2Root

// ReclaimAll removes every kind of state that owners no longer alive left
// behind, in sweep order, on the given cgroups, or on the cgroup v2 root when
// none is given. Every kind is tried even if an earlier one fails.
//
// Unlike the Reconcile functions it neither needs Enable nor remembers what it
// did: it is the sweep a service manager runs after sing-box exits, through
// `sing-box tools ebpf reclaim`, and it reclaims each time it is called.
func ReclaimAll(cgroupPaths ...string) error {
	if len(cgroupPaths) == 0 {
		// No cgroup program can be attached without a cgroup v2 hierarchy, so
		// there is nothing of that kind to reclaim on a system without one.
		if _, err := detectCgroup2Root(); err == nil {
			cgroupPaths = []string{""}
		}
	}
	var errs []error
	for _, path := range cgroupPaths {
		if err := reclaim(kindCgroup, cleanCgroupPath(path)); err != nil {
			errs = append(errs, err)
		}
	}
	for k := kindCgroup + 1; k < kindCount; k++ {
		if err := reclaim(k, ""); err != nil {
			errs = append(errs, err)
		}
	}
	return E.Errors(errs...)
}

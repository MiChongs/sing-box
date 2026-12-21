//go:build with_ebpf && (linux || android)

package ebpfguard

import (
	commonEBPF "github.com/MiChongs/sing-ebpf"
	ebpfRuntime "github.com/MiChongs/sing-ebpf/runtime"
	E "github.com/sagernet/sing/common/exceptions"
)

// kind is a sort of kernel state that outlives its owner.
//
// Kinds are numbered in the order a sweep reclaims them: interception first, so
// that nothing is redirected any more when the routes behind it go away.
type kind uint8

const (
	// kindCgroup is the legacy cgroup attachments. Its argument is the cgroup,
	// empty for the cgroup v2 root.
	kindCgroup kind = iota
	// kindTC is the clsact filters of the TC fallback, on every interface.
	kindTC
	// kindRoutes is the redirect prefix routes.
	kindRoutes
	// kindLocalnet is the route_localnet settings packet rewrite enabled on the
	// interfaces it attached to. Last, since it is what lets those interfaces
	// accept the rewritten packets.
	kindLocalnet
	kindCount
)

var kindNames = [kindCount]string{
	kindCgroup:   "cgroup programs",
	kindTC:       "TC filters",
	kindRoutes:   "redirect routes",
	kindLocalnet: "route_localnet settings",
}

func (k kind) String() string {
	return kindNames[k]
}

// reclaimers remove the state of each kind whose owners are gone. They prove
// ownership through instance slots, so the state of live instances, in this
// process or in another, is never touched. Tests replace them.
var reclaimers = [kindCount]func(argument string) error{
	kindCgroup:   commonEBPF.ReclaimCgroup,
	kindTC:       func(string) error { return ebpfRuntime.ReclaimTCFilters() },
	kindRoutes:   func(string) error { return commonEBPF.ReclaimRedirectRoutes() },
	kindLocalnet: func(string) error { return ebpfRuntime.ReclaimSharedRewriteLocalnet() },
}

func reclaim(k kind, argument string) error {
	err := reclaimers[k](argument)
	if err == nil {
		return nil
	}
	if argument != "" {
		return E.Cause(err, "reclaim stale eBPF ", k.String(), " of ", argument)
	}
	return E.Cause(err, "reclaim stale eBPF ", k.String())
}

// Package ebpfguard reclaims the kernel state an eBPF inbound leaves behind
// when sing-box exits without closing it.
//
// Legacy cgroup attachments (kernels before Linux 5.7, which covers most
// Android devices), clsact filters and the redirect prefix routes outlive the
// process. A panic, SIGKILL or the OOM killer skips every deferred cleanup, and
// the device has no network until sing-box starts again.
//
// The first eBPF attachment starts a guardian: the sing-box executable again,
// in its own session, reading a pipe. Each kind of state is reclaimed by a
// provider, and sing-box registers a provider on the pipe before creating the
// state it covers. The pipe reaches end of file however sing-box exits; the
// guardian then waits for the process to be gone and runs every registered
// provider once. Providers only reclaim state whose owners are no longer
// alive, so they run on every exit, clean or not.
package ebpfguard

// guardianEnvironment marks the guardian process. Its value is the pid of the
// sing-box process it watches.
const guardianEnvironment = "SING_BOX_EBPF_GUARDIAN"

// Provider names. A registration is one line on the pipe: the name, a space
// and the provider's argument.
const (
	providerCgroup = "cgroup"
	providerTC     = "tc"
	providerRoutes = "routes"
)

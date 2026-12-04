// Package ebpfguard reclaims the kernel state an eBPF inbound leaves behind
// when sing-box exits without closing it.
//
// Kernels without cgroup BPF links (before Linux 5.7, which covers most Android
// devices) attach the interception programs with legacy BPF_PROG_ATTACH, and
// those belong to the cgroup rather than to the process. The clsact fallback of
// the TC data plane installs filters that outlive the process too. A panic,
// SIGKILL or the OOM killer skips every deferred cleanup, so the programs keep
// redirecting every connection of the device to a listener that no longer
// exists: the device has no network until sing-box is started again.
//
// A process can not clean up after its own death, so the first eBPF attachment
// starts a guardian: the sing-box executable again, in its own session, that
// holds the read end of a pipe and waits. The pipe reaches end of file however
// sing-box exits, and the guardian then reclaims the state of every sing-ebpf
// owner that is no longer alive. Reclaim never touches a live owner and finds
// nothing after a clean shutdown, so it runs on every exit.
package ebpfguard

const (
	// guardianEnvironment marks the guardian process. Its value is the pid
	// of the sing-box process it watches.
	guardianEnvironment = "SING_BOX_EBPF_GUARDIAN"
	// guardianStateFD is the descriptor the guardian reads its state from.
	guardianStateFD = 3
)

// state is what the guardian reclaims once its process has exited.
type state struct {
	Cgroups []string `json:"cgroups,omitempty"`
	TC      bool     `json:"tc,omitempty"`
}

func (s state) empty() bool {
	return len(s.Cgroups) == 0 && !s.TC
}

// Package ebpfguard removes the kernel state that eBPF inbounds of earlier
// sing-box processes left behind, without a process of its own.
//
// Most of that state goes away with its owner: the kernel releases BPF links,
// through which cgroup programs (Linux 5.7 and later) and TCX programs (Linux
// 6.6 and later) are attached, together with the owner's descriptors, however
// the owner exits. Three kinds outlive it: legacy cgroup attachments on older
// kernels (most Android devices), the clsact filters of the TC fallback and the
// redirect prefix routes. A panic, SIGKILL or the OOM killer skips the close
// that would remove them.
//
// Removing them needs no record of who created them. sing-ebpf keys each piece
// of such state by an instance slot, and holding a slot means holding an
// abstract unix socket bound to the slot's name, which the kernel releases when
// the holder exits. A slot that can still be bound therefore proves its state
// stale, and holding it while the state is removed keeps a starting instance
// off it. The kernel is the only record: there is no state file, no watcher
// process and no pipe.
//
// Stale state is removed at two points, neither of which depends on the exit
// path that a crash skips:
//
//   - In process, the Reconcile functions remove what earlier processes left
//     of a kind before this process first creates state of that kind, once per
//     process. The sing-box executable opts in with Enable.
//   - Out of band, ReclaimAll runs the whole sweep whenever it is called. The
//     `sing-box tools ebpf reclaim` command exposes it to service managers, so
//     that one which restarts sing-box, or runs a command after it stops
//     (systemd ExecStopPost=, an Android service script), can reclaim right
//     after a crash instead of waiting for the next start.
package ebpfguard

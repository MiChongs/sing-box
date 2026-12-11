//go:build !with_ebpf || (!linux && !android)

package ebpfguard

// Main does nothing without the eBPF inbound.
func Main() {}

func WatchCgroup(string) error { return nil }

func WatchTC() error { return nil }

func WatchRoutes() error { return nil }

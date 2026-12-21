//go:build !with_ebpf || (!linux && !android)

package ebpfguard

// Enable does nothing without the eBPF inbound.
func Enable() {}

func ReconcileCgroup(string) error { return nil }

func ReconcileTC() error { return nil }

func ReconcileRoutes() error { return nil }

func ReconcileLocalnet() error { return nil }

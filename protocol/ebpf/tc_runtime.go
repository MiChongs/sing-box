//go:build with_ebpf && (linux || android)

package ebpf

import (
	commonEBPF "github.com/MiChongs/sing-ebpf"
	kernelRuntime "github.com/MiChongs/sing-ebpf/runtime"
)

// Consumer-side aliases keep the adapter independent of the implementation
// package's concrete resource types.
type tcRuntime = kernelRuntime.TCRuntime
type tcRuntimeConfig = kernelRuntime.TCRuntimeConfig
type tcNamespace = kernelRuntime.TCNamespace

var newTCNamespace = kernelRuntime.NewTCNamespace

func newTCRuntime(backend *commonEBPF.TCBackend, config tcRuntimeConfig) (tcRuntime, error) {
	config.Backend = backend
	dataPlane, err := kernelRuntime.NewTCRuntime(config)
	// A failed start that cleaned up after itself comes back as a nil
	// *tcDataPlane inside a non-nil interface. Keep it out of the inbound,
	// where every non-nil runtime is taken to own something.
	if err != nil && (dataPlane == nil || dataPlane.IsClosed()) {
		return nil, err
	}
	return dataPlane, err
}

func newUnstartedTCRuntime(backend *commonEBPF.TCBackend) tcRuntime {
	return kernelRuntime.NewUnstartedTCRuntime(backend)
}

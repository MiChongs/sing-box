//go:build !generate_completions

package main

import (
	"github.com/sagernet/sing-box/internal/ebpfguard"
	"github.com/sagernet/sing-box/log"
)

func main() {
	// Lets eBPF inbounds reclaim what earlier sing-box processes left in the
	// kernel before they create their own state. Library builds do not opt in.
	ebpfguard.Enable()
	if err := mainCommand.Execute(); err != nil {
		log.Fatal(err)
	}
}

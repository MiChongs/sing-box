//go:build !generate_completions

package main

import (
	"github.com/sagernet/sing-box/internal/ebpfguard"
	"github.com/sagernet/sing-box/log"
)

func main() {
	// Runs the eBPF guardian and exits when this process was started as one.
	ebpfguard.Main()
	if err := mainCommand.Execute(); err != nil {
		log.Fatal(err)
	}
}

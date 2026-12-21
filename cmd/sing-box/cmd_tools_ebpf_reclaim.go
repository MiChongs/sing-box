//go:build with_ebpf && (linux || android)

package main

import (
	"github.com/sagernet/sing-box/internal/ebpfguard"
	"github.com/sagernet/sing-box/log"

	"github.com/spf13/cobra"
)

var commandEBPFReclaimCgroupPath []string

var commandEBPFReclaim = &cobra.Command{
	Use:   "reclaim",
	Short: "Remove eBPF kernel state left by sing-box processes that are no longer running",
	Long: `Remove the eBPF kernel state that sing-box processes left behind after exiting
without closing (a panic, SIGKILL or the OOM killer): legacy cgroup attachments,
clsact filters of the TC fallback, redirect prefix routes, and route_localnet
that shared packet rewrite enabled on an interface.

State of running sing-box processes is never touched, so a service manager can
run this whenever sing-box stops, for example as systemd ExecStopPost= or after
sing-box returns in an Android service script.`,
	Args: cobra.NoArgs,
	Run: func(cmd *cobra.Command, args []string) {
		if err := ebpfguard.ReclaimAll(commandEBPFReclaimCgroupPath...); err != nil {
			log.Fatal(err)
		}
	},
}

func init() {
	commandEBPFReclaim.Flags().StringSliceVar(&commandEBPFReclaimCgroupPath, "cgroup-path", nil, "Cgroup v2 path a local cgroup data plane used (repeatable; empty uses the cgroup v2 root)")
	commandEBPF.AddCommand(commandEBPFReclaim)
}

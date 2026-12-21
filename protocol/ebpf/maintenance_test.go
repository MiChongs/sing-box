//go:build with_ebpf && (linux || android)

package ebpf

import (
	"testing"
	"time"

	commonEBPF "github.com/MiChongs/sing-ebpf"
)

func TestTCAssignmentPressureHysteresis(t *testing.T) {
	usage := commonEBPF.MapUsage{Entries: 70, Capacity: 100}
	active, rounds, entered, exited := updateTCAssignmentPressure(false, 0, usage)
	if !active || rounds != 0 || !entered || exited {
		t.Fatalf("pressure did not enter: active=%v rounds=%d entered=%v exited=%v", active, rounds, entered, exited)
	}
	usage.Entries = 50
	for round := uint32(1); round <= tcAssignmentPressureExitRounds; round++ {
		active, rounds, entered, exited = updateTCAssignmentPressure(active, rounds, usage)
		if round < tcAssignmentPressureExitRounds && (!active || rounds != round || entered || exited) {
			t.Fatalf("pressure exited too early at round %d: active=%v rounds=%d entered=%v exited=%v", round, active, rounds, entered, exited)
		}
	}
	if active || rounds != 0 || entered || !exited {
		t.Fatalf("pressure did not clear: active=%v rounds=%d entered=%v exited=%v", active, rounds, entered, exited)
	}
}

func TestTCAssignmentPartialUsageIsNotPressureEvidence(t *testing.T) {
	active, rounds, entered, exited := updateTCAssignmentPressure(false, 0, commonEBPF.MapUsage{})
	if active || rounds != 0 || entered || exited {
		t.Fatalf("empty/unknown usage changed pressure state: active=%v rounds=%d entered=%v exited=%v", active, rounds, entered, exited)
	}
}
func TestTCSweepReportsIndependentMapValidity(t *testing.T) {
	i := &Inbound{}
	i.recordTCAssignmentSweep(commonEBPF.TCFlowSweepResult{
		Usage: commonEBPF.MapUsage{Entries: 7, Capacity: 64}, UsageKnown: true,
		ReturnUsage: commonEBPF.MapUsage{Entries: 40, Capacity: 64}, ReturnUsageKnown: true, Complete: true,
	})
	i.recordTCAssignmentSweep(commonEBPF.TCFlowSweepResult{
		Usage: commonEBPF.MapUsage{Entries: 8, Capacity: 64}, UsageKnown: true,
		FailureMap: "sb_tc_return", Failure: "scan",
	})
	if !i.tcAssignmentSweepUsageKnown.Load() || i.tcReturnSweepUsageKnown.Load() {
		t.Fatal("return failure erased assignment validity or reported stale return usage as current")
	}
	if i.tcAssignmentSweepEntries.Load() != 8 || i.tcReturnSweepEntries.Load() != 40 {
		t.Fatal("per-map snapshots were mixed")
	}
	if name, _ := i.tcAssignmentSweepFailureMap.Load().(string); name != "sb_tc_return" {
		t.Fatalf("failure map = %q", name)
	}
	if i.tcAssignmentSampledPeak.Load() != 8 || i.tcReturnSampledPeak.Load() != 40 {
		t.Fatal("failed scan changed the last known peak")
	}
	i.recordTCAssignmentSweep(commonEBPF.TCFlowSweepResult{
		Usage: commonEBPF.MapUsage{Entries: 1, Capacity: 64}, UsageKnown: true,
		ReturnUsage: commonEBPF.MapUsage{Entries: 2, Capacity: 64}, ReturnUsageKnown: true, Complete: true,
	})
	if i.tcAssignmentSampledPeak.Load() != 8 || i.tcReturnSampledPeak.Load() != 40 {
		t.Fatal("lower occupancy erased lifetime sampled peaks")
	}
}

// Released return routes have to leave the map faster than short connections
// fill it: looking for them later, or for the first time only after the common
// cooldown, stalled every new connection once about 32000 had ended.
func TestReleasedReturnRoutesAreReclaimedInTime(t *testing.T) {
	const capacity = 32768
	if first := tcAssignmentMaintenanceSchedule().Cooldown; first > 2*time.Second {
		t.Fatalf("the first pass over released return routes waits %s", first)
	}
	if interval := tcReturnReleaseInterval(1, capacity); interval != tcReturnReleaseMinInterval {
		t.Fatalf("few released routes cost a pass every %s", interval)
	}
	if interval := tcReturnReleaseInterval(capacity/4, capacity); interval != tcReturnReleaseBusyInterval {
		t.Fatalf("many released routes wait %s", interval)
	}
	if interval := tcReturnReleaseInterval(1, 0); interval != tcReturnReleaseMinInterval {
		t.Fatalf("an unknown capacity reads as pressure: %s", interval)
	}
}

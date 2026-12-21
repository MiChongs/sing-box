//go:build with_ebpf && (linux || android)

package ebpf

import (
	"errors"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	commonEBPF "github.com/MiChongs/sing-ebpf"
	"github.com/sagernet/sing-box/log"
)

// A shared packet-rewrite backend is prepared inside the runtime's reconcile,
// under the runtime lock, while a rule-set or DNS-driven policy refresh holds
// bypassRuleSetAccess and waits for that same runtime lock to find the
// backend. Preparing must therefore never wait for bypassRuleSetAccess.
func TestSharedStartingPolicyTakesNoRuleSetLock(t *testing.T) {
	inbound := newBypassTestInbound(t)
	inbound.sharedInitialDestinations = passDecisions("192.0.2.0/24")

	inbound.bypassRuleSetAccess.Lock()
	result := make(chan []commonEBPF.CIDRDecision, 1)
	go func() {
		policy, err := inbound.sharedStartingPolicy()
		if err != nil {
			t.Error(err)
		}
		result <- policy
	}()
	select {
	case policy := <-result:
		if !bypassPolicyContains(policy, "192.0.2.1") {
			t.Fatalf("starting policy %v lacks the initial destinations", policy)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("preparing a shared backend waited for the rule-set lock")
	}
	inbound.bypassRuleSetAccess.Unlock()

	// Once the scope has asked for a policy, a backend prepared later starts
	// from that one, not from an older or an empty one.
	requested := passDecisions("192.0.2.0/24", "198.51.100.0/24")
	inbound.bypassRuleSetAccess.Lock()
	if err := inbound.applyRuleSetPolicyLocked(true, requested); err != nil {
		t.Fatal(err)
	}
	inbound.bypassRuleSetAccess.Unlock()
	policy, err := inbound.sharedStartingPolicy()
	if err != nil {
		t.Fatal(err)
	}
	if !bypassPolicyContains(policy, "198.51.100.1") {
		t.Fatalf("starting policy %v is not the requested one", policy)
	}
}

func passDecisions(prefixes ...string) []commonEBPF.CIDRDecision {
	decisions := make([]commonEBPF.CIDRDecision, 0, len(prefixes))
	for _, prefix := range prefixes {
		decisions = append(decisions, commonEBPF.CIDRDecision{Prefix: netip.MustParsePrefix(prefix), Action: commonEBPF.DecisionPass})
	}
	return decisions
}

type lookupCountingTracker struct {
	processTrackerOwner
	lookups atomic.Uint64
}

func (t *lookupCountingTracker) LookupOwner(uint64) (commonEBPF.ProcessSocketOwner, error) {
	t.lookups.Add(1)
	return commonEBPF.ProcessSocketOwner{}, errors.New("no owner")
}

// Connection handlers look up socket owners while Close replaces the process
// tracker. They must see either the tracker or none, never a half-written
// field (run with -race).
func TestProcessOwnerLookupDuringTrackerReplacement(t *testing.T) {
	inbound := &Inbound{}
	inbound.logger = log.NewNOPFactory().Logger()
	tracker := &lookupCountingTracker{}
	var (
		workers sync.WaitGroup
		stop    atomic.Bool
	)
	for range 4 {
		workers.Go(func() {
			for !stop.Load() {
				if owner := inbound.lookupProcessInfo(1); owner != nil {
					t.Error("a failed lookup returned an owner")
					return
				}
			}
		})
	}
	for range 1000 {
		inbound.lifecycleAccess.Lock()
		inbound.setProcessTracker(tracker)
		inbound.setProcessTracker(nil)
		inbound.lifecycleAccess.Unlock()
	}
	inbound.setProcessTracker(tracker)
	for tracker.lookups.Load() == 0 {
		time.Sleep(time.Millisecond)
	}
	stop.Store(true)
	workers.Wait()
	if inbound.lookupProcessInfo(0) != nil {
		t.Fatal("a zero socket cookie must not be looked up")
	}
}

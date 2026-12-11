//go:build linux

package process

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestProcessPathGlobalHitSkipsUIDScan(t *testing.T) {
	var scopes []uint32
	c := newProcessPathCache(func(_ context.Context, uid uint32) (processPathIndex, error) {
		scopes = append(scopes, uid)
		if uid == processScanAllUsers {
			return pathIndex(map[uint32][]string{1: {"netd"}, 2: {"netd", "helper"}}), nil
		}
		return processPathIndex{}, nil
	})
	defer c.close()
	_, err := c.find(context.Background(), 1, 10001, true)
	require.NoError(t, err)
	paths, err := c.find(context.Background(), 2, 10002, true)
	require.NoError(t, err)
	require.Equal(t, []string{"netd", "helper"}, paths)
	require.Equal(t, []uint32{10001, processScanAllUsers}, scopes)
}

func TestProcessPathNewInodeAndLoggingBudget(t *testing.T) {
	var calls atomic.Int32
	c := newProcessPathCache(func(_ context.Context, uid uint32) (processPathIndex, error) {
		calls.Add(1)
		if uid == processScanAllUsers {
			return pathIndex(map[uint32][]string{uint32(calls.Load()): {"netd"}}), nil
		}
		return processPathIndex{}, nil
	})
	defer c.close()
	_, err := c.find(context.Background(), 2, 10001, false)
	require.NoError(t, err)
	_, err = c.find(context.Background(), 4, 10001, false)
	require.ErrorIs(t, err, ErrNotFound)
	require.EqualValues(t, 2, calls.Load())
	// A deferred logging lookup must not poison the full lookup's cache.
	paths, err := c.find(context.Background(), 4, 10001, true)
	require.NoError(t, err)
	require.Equal(t, []string{"netd"}, paths)
	require.EqualValues(t, 4, calls.Load())
}

func TestProcessPathNegativeCache(t *testing.T) {
	var calls atomic.Int32
	var clock atomic.Int64
	c := newProcessPathCache(func(context.Context, uint32) (processPathIndex, error) { calls.Add(1); return processPathIndex{}, nil })
	c.now = func() time.Time { return time.Unix(0, clock.Load()) }
	defer c.close()
	for range 2 {
		_, err := c.find(context.Background(), 1, 10001, true)
		require.ErrorIs(t, err, ErrNotFound)
	}
	require.EqualValues(t, 2, calls.Load())
	// A different inode is not a cached miss, even within the lifetime.
	_, err := c.find(context.Background(), 2, 10001, true)
	require.ErrorIs(t, err, ErrNotFound)
	require.EqualValues(t, 4, calls.Load())
	clock.Store(int64(processPathMissLifetime + time.Nanosecond))
	_, err = c.find(context.Background(), 1, 10001, true)
	require.ErrorIs(t, err, ErrNotFound)
	require.EqualValues(t, 6, calls.Load())
}

func TestProcessPathConcurrentScanAndCancellation(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	var calls atomic.Int32
	c := newProcessPathCache(func(context.Context, uint32) (processPathIndex, error) {
		if calls.Add(1) == 1 {
			close(started)
		}
		<-release
		return pathIndex(map[uint32][]string{1: {"one"}, 2: {"two"}}), nil
	})
	defer c.close()
	ctx, cancel := context.WithCancel(context.Background())
	first := make(chan error, 1)
	go func() { _, err := c.find(ctx, 1, 42, true); first <- err }()
	<-started
	cancel()
	require.ErrorIs(t, <-first, context.Canceled)
	var group sync.WaitGroup
	for range 32 {
		group.Go(func() {
			paths, err := c.find(context.Background(), 2, 42, true)
			require.NoError(t, err)
			require.Equal(t, []string{"two"}, paths)
		})
	}
	close(release)
	group.Wait()
	require.EqualValues(t, 1, calls.Load())
}

func TestProcessPathSingleActiveScanAcrossUIDs(t *testing.T) {
	var inFlight atomic.Int32
	var maxInFlight atomic.Int32
	firstStarted := make(chan struct{})
	releaseFirst := make(chan struct{})
	c := newProcessPathCache(func(_ context.Context, scope uint32) (processPathIndex, error) {
		cur := inFlight.Add(1)
		for {
			prev := maxInFlight.Load()
			if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
				break
			}
		}
		defer inFlight.Add(-1)
		if scope == 1001 {
			close(firstStarted)
			<-releaseFirst
			return pathIndex(map[uint32][]string{1: {"app1"}}), nil
		}
		return pathIndex(map[uint32][]string{2: {"app2"}}), nil
	})
	defer c.close()

	var wg sync.WaitGroup
	wg.Go(func() {
		paths, err := c.find(context.Background(), 1, 1001, true)
		require.NoError(t, err)
		require.Equal(t, []string{"app1"}, paths)
	})
	<-firstStarted
	for range 8 {
		wg.Go(func() {
			paths, err := c.find(context.Background(), 2, 1002, true)
			require.NoError(t, err)
			require.Equal(t, []string{"app2"}, paths)
		})
	}
	time.Sleep(20 * time.Millisecond)
	require.EqualValues(t, 1, inFlight.Load(), "cross-UID lookups must serialize behind the single active scan")
	close(releaseFirst)
	wg.Wait()
	require.EqualValues(t, 1, maxInFlight.Load())
}

func TestProcessPathResetDiscardsOldScan(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	c := newProcessPathCache(func(_ context.Context, _ uint32) (processPathIndex, error) {
		if calls.Add(1) == 1 {
			close(started)
			<-release
			return pathIndex(map[uint32][]string{1: {"old"}}), nil
		}
		return pathIndex(map[uint32][]string{1: {"new"}}), nil
	})
	defer c.close()
	result := make(chan error, 1)
	go func() { _, err := c.find(context.Background(), 1, 42, true); result <- err }()
	<-started
	c.access.Lock()
	oldScan := c.running[42]
	c.access.Unlock()
	require.NotNil(t, oldScan)
	c.reset()
	require.ErrorIs(t, <-result, context.Canceled)
	paths, err := c.find(context.Background(), 1, 42, true)
	require.NoError(t, err)
	require.Equal(t, []string{"new"}, paths)
	close(release)
	<-oldScan.done
	require.Equal(t, []string{"new"}, c.cached(1, 42))
	c.close()
	_, err = c.find(context.Background(), 1, 42, true)
	require.ErrorIs(t, err, context.Canceled)
}

func TestProcessPathScanErrorIsNotNegativeCached(t *testing.T) {
	var calls atomic.Int32
	failure := errors.New("procfs unavailable")
	c := newProcessPathCache(func(context.Context, uint32) (processPathIndex, error) {
		if calls.Add(1) == 1 {
			return processPathIndex{}, failure
		}
		return pathIndex(map[uint32][]string{1: {"ok"}}), nil
	})
	defer c.close()
	_, err := c.find(context.Background(), 1, 42, true)
	require.ErrorIs(t, err, failure)
	paths, err := c.find(context.Background(), 1, 42, true)
	require.NoError(t, err)
	require.Equal(t, []string{"ok"}, paths)
}

func TestProcessPathCacheCapacity(t *testing.T) {
	c := newProcessPathCache(func(context.Context, uint32) (processPathIndex, error) { return processPathIndex{}, nil })
	c.scanInterval = 0
	defer c.close()
	for i := range uint32(processPathMissCapacity + 10) {
		_, err := c.find(context.Background(), i, i, true)
		require.ErrorIs(t, err, ErrNotFound)
	}
	c.access.Lock()
	defer c.access.Unlock()
	require.LessOrEqual(t, len(c.snapshots), processPathCapacity)
	require.LessOrEqual(t, len(c.misses), processPathMissCapacity)
	require.LessOrEqual(t, len(c.scanStarts), processPathCapacity)
}

func TestProcessPathScansAreSpacedAndShared(t *testing.T) {
	var (
		calls  atomic.Int32
		starts = make(chan time.Time, 8)
	)
	c := newProcessPathCache(func(_ context.Context, uid uint32) (processPathIndex, error) {
		calls.Add(1)
		starts <- time.Now()
		return pathIndex(map[uint32][]string{uint32(calls.Load()): {"netd"}}), nil
	})
	c.scanInterval = 100 * time.Millisecond
	defer c.close()
	// The first required miss scans at once.
	_, err := c.find(context.Background(), 1, processScanAllUsers, true)
	require.NoError(t, err)
	first := <-starts
	// Misses right after it wait for the next slot and share one scan,
	// which still starts after each of them arrived.
	requested := time.Now()
	var group sync.WaitGroup
	for range 16 {
		group.Go(func() {
			paths, findErr := c.find(context.Background(), 2, processScanAllUsers, true)
			require.NoError(t, findErr)
			require.Equal(t, []string{"netd"}, paths)
		})
	}
	group.Wait()
	second := <-starts
	require.EqualValues(t, 2, calls.Load())
	require.GreaterOrEqual(t, second.Sub(first), c.scanInterval-5*time.Millisecond)
	require.True(t, second.After(requested))
}

func TestProcessPathDelayedScanCanceledByReset(t *testing.T) {
	var calls atomic.Int32
	c := newProcessPathCache(func(context.Context, uint32) (processPathIndex, error) {
		calls.Add(1)
		return processPathIndex{}, nil
	})
	c.scanInterval = time.Hour
	defer c.close()
	_, err := c.find(context.Background(), 1, 42, true)
	require.ErrorIs(t, err, ErrNotFound)
	require.EqualValues(t, 2, calls.Load())
	result := make(chan error, 1)
	go func() { _, findErr := c.find(context.Background(), 2, 42, true); result <- findErr }()
	require.Eventually(t, func() bool {
		c.access.Lock()
		defer c.access.Unlock()
		return c.scans[42] != nil
	}, time.Second, time.Millisecond)
	c.reset()
	require.ErrorIs(t, <-result, context.Canceled)
	// After a reset the scope is scanned again without waiting.
	_, err = c.find(context.Background(), 2, 42, true)
	require.ErrorIs(t, err, ErrNotFound)
	require.EqualValues(t, 4, calls.Load())
}

func TestProcessPathConcurrentMissTriggersFreshSharedScan(t *testing.T) {
	type findResult struct {
		paths []string
		err   error
	}
	waitSignal := func(ch <-chan struct{}, label string) {
		t.Helper()
		select {
		case <-ch:
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for %s", label)
		}
	}
	waitResult := func(ch <-chan findResult, label string) findResult {
		t.Helper()
		select {
		case res := <-ch:
			return res
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for %s", label)
			return findResult{}
		}
	}

	firstStarted := make(chan struct{})
	releaseFirst := make(chan struct{})
	secondStarted := make(chan struct{})
	releaseSecond := make(chan struct{})
	joinedPending := make(chan struct{}, 8)
	joinedRunning := make(chan struct{}, 8)
	var calls atomic.Int32
	c := newProcessPathCache(func(_ context.Context, _ uint32) (processPathIndex, error) {
		switch calls.Add(1) {
		case 1:
			close(firstStarted)
			<-releaseFirst
			// Scan 1 already walked the PID before inodes 2 and 3 were opened.
			return pathIndex(map[uint32][]string{1: {"/app/one"}}), nil
		case 2:
			close(secondStarted)
			<-releaseSecond
			return pathIndex(map[uint32][]string{1: {"/app/one"}, 2: {"/app/two"}, 3: {"/app/three"}}), nil
		default:
			return pathIndex(map[uint32][]string{1: {"/app/one"}, 2: {"/app/two"}, 3: {"/app/three"}, 4: {"/app/four"}}), nil
		}
	})
	c.isAndroid = true
	c.scanInterval = 0
	c.onJoinScan = func(pending bool) {
		if pending {
			joinedPending <- struct{}{}
		} else {
			joinedRunning <- struct{}{}
		}
	}
	defer c.close()

	firstDone := make(chan findResult, 1)
	go func() {
		paths, err := c.find(context.Background(), 1, 10001, true)
		firstDone <- findResult{paths: paths, err: err}
	}()
	waitSignal(joinedPending, "lookup creating scan 1")
	waitSignal(firstStarted, "scan 1 start")

	// Three required lookups and one logging lookup (distinct inode 4) arrive
	// while scan 1 is in flight. Required lookups must not treat scan 1 as an
	// authoritative miss, and instead share scan 2; the logging lookup reuses
	// the running scan 1.
	secondDone := make(chan findResult, 1)
	thirdDone := make(chan findResult, 1)
	missingDone := make(chan findResult, 1)
	loggingDone := make(chan findResult, 1)
	go func() {
		paths, err := c.find(context.Background(), 2, 10001, true)
		secondDone <- findResult{paths: paths, err: err}
	}()
	go func() {
		paths, err := c.find(context.Background(), 3, 10001, true)
		thirdDone <- findResult{paths: paths, err: err}
	}()
	go func() {
		paths, err := c.find(context.Background(), 99, 10001, true)
		missingDone <- findResult{paths: paths, err: err}
	}()
	go func() {
		paths, err := c.find(context.Background(), 4, 10001, false)
		loggingDone <- findResult{paths: paths, err: err}
	}()
	for range 3 {
		waitSignal(joinedPending, "required lookup joining scan 2")
	}
	waitSignal(joinedRunning, "logging lookup joining scan 1")

	close(releaseFirst)
	firstRes := waitResult(firstDone, "inode 1 result")
	require.NoError(t, firstRes.err)
	require.Equal(t, []string{"/app/one"}, firstRes.paths)
	loggingRes := waitResult(loggingDone, "logging inode 4 result")
	require.ErrorIs(t, loggingRes.err, ErrNotFound)

	waitSignal(secondStarted, "scan 2 start")
	close(releaseSecond)

	secondRes := waitResult(secondDone, "inode 2 result")
	require.NoError(t, secondRes.err)
	require.Equal(t, []string{"/app/two"}, secondRes.paths)
	thirdRes := waitResult(thirdDone, "inode 3 result")
	require.NoError(t, thirdRes.err)
	require.Equal(t, []string{"/app/three"}, thirdRes.paths)
	missingRes := waitResult(missingDone, "inode 99 result")
	require.ErrorIs(t, missingRes.err, ErrNotFound)
	require.EqualValues(t, 2, calls.Load())

	// Inode 99 was genuinely absent from scan 2 (which started after the request),
	// so it is negative-cached and does not trigger a 3rd scan.
	_, err := c.find(context.Background(), 99, 10001, true)
	require.ErrorIs(t, err, ErrNotFound)
	require.EqualValues(t, 2, calls.Load())

	// Inode 4 was only searched by the logging lookup during scan 1, so it must
	// not be negative-cached; a required lookup refreshes and resolves it.
	paths, err := c.find(context.Background(), 4, 10001, true)
	require.NoError(t, err)
	require.Equal(t, []string{"/app/four"}, paths)
	require.EqualValues(t, 3, calls.Load())
}

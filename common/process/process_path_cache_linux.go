//go:build linux

package process

import (
	"context"
	"fmt"
	"sync"
	"time"

	C "github.com/sagernet/sing-box/constant"
)

const (
	processPathLifetime     = time.Second
	processPathMissLifetime = 200 * time.Millisecond
	processPathCapacity     = 64
	processPathMissCapacity = 256
	// processPathScanInterval spaces out the scans of one scope. A required
	// lookup of a socket missing from the last snapshot needs a scan that
	// starts after it arrived; lookups arriving within the interval share the
	// next scan instead of each walking every process descriptor in turn.
	processPathScanInterval = 200 * time.Millisecond
)

type processPathSnapshot struct {
	paths   processPathIndex
	expires time.Time
}

type processPathKey struct{ inode, uid uint32 }

type processPathScan struct {
	done     chan struct{}
	snapshot processPathSnapshot
	err      error
}

// Snapshots cache positive matches only. An inode absent from an old snapshot
// may be a newly created socket, so required lookups must refresh that scope.
// Negative entries refer only to an inode explicitly searched by a caller.
// Scans of one scope are shared and spaced out, and at most one procfs walk
// runs at a time across all scopes.
type processPathCache struct {
	access       sync.Mutex
	snapshots    map[uint32]processPathSnapshot
	misses       map[processPathKey]time.Time
	scans        map[uint32]*processPathScan
	running      map[uint32]*processPathScan
	scanStarts   map[uint32]time.Time
	ctx          context.Context
	cancel       context.CancelFunc
	generation   uint64
	closed       bool
	isAndroid    bool
	scanSlot     chan struct{}
	now          func() time.Time
	scanInterval time.Duration
	build        func(context.Context, uint32) (processPathIndex, error)
	onJoinScan   func(pending bool)
}

func newProcessPathCache(build func(context.Context, uint32) (processPathIndex, error)) *processPathCache {
	c := &processPathCache{
		isAndroid:    C.IsAndroid,
		now:          time.Now,
		scanInterval: processPathScanInterval,
		build:        build,
	}
	c.reset()
	return c
}

func (c *processPathCache) reset() {
	c.access.Lock()
	defer c.access.Unlock()
	if c.closed {
		return
	}
	if c.cancel != nil {
		c.cancel()
	}
	c.ctx, c.cancel = context.WithCancel(context.Background())
	c.generation++
	c.snapshots = make(map[uint32]processPathSnapshot)
	c.misses = make(map[processPathKey]time.Time)
	c.scans = make(map[uint32]*processPathScan)
	c.running = make(map[uint32]*processPathScan)
	c.scanStarts = make(map[uint32]time.Time)
	// Scans of a discarded generation may still be walking procfs; they keep
	// the old slot so that they do not hold back the scans of this one.
	c.scanSlot = make(chan struct{}, 1)
}

func (c *processPathCache) close() {
	c.access.Lock()
	defer c.access.Unlock()
	c.closed = true
	c.cancel()
	clear(c.snapshots)
	clear(c.misses)
	clear(c.scanStarts)
}

func (c *processPathCache) cached(inode, uid uint32) []string {
	c.access.Lock()
	defer c.access.Unlock()
	return c.cachedLocked(inode, uid)
}

func (c *processPathCache) cachedLocked(inode, uid uint32) []string {
	for _, scope := range c.scopes(uid) {
		if entry, ok := c.snapshots[scope]; ok && c.now().Before(entry.expires) {
			if paths := entry.paths.lookup(inode); len(paths) > 0 {
				return paths
			}
		}
	}
	return nil
}

func (c *processPathCache) find(ctx context.Context, inode, uid uint32, required bool) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	c.access.Lock()
	if c.closed {
		c.access.Unlock()
		return nil, context.Canceled
	}
	if paths := c.cachedLocked(inode, uid); len(paths) > 0 {
		c.access.Unlock()
		return paths, nil
	}
	key := processPathKey{inode, uid}
	if until, ok := c.misses[key]; ok && c.now().Before(until) {
		c.access.Unlock()
		return nil, processPathNotFound(inode, uid)
	}
	generation := c.generation
	c.access.Unlock()
	complete := true
	// A socket UID can differ from the UID of its holder (privilege drops,
	// descriptor passing). Preserve the all-process fallback on non-Android
	// Linux.
	for _, scope := range c.scopes(uid) {
		paths, scanned, err := c.scan(ctx, scope, inode, required, generation)
		if err != nil {
			return nil, err
		}
		if len(paths) > 0 {
			return paths, nil
		}
		complete = complete && scanned
	}
	c.access.Lock()
	if complete && generation == c.generation && !c.closed {
		if len(c.misses) >= processPathMissCapacity {
			for key := range c.misses {
				delete(c.misses, key)
				break
			}
		}
		c.misses[key] = c.now().Add(processPathMissLifetime)
	}
	c.access.Unlock()
	return nil, processPathNotFound(inode, uid)
}

func (c *processPathCache) scan(ctx context.Context, scope, inode uint32, required bool, generation uint64) ([]string, bool, error) {
	c.access.Lock()
	if c.closed || c.generation != generation {
		c.access.Unlock()
		return nil, false, context.Canceled
	}
	if entry, ok := c.snapshots[scope]; ok && c.now().Before(entry.expires) {
		if paths := entry.paths.lookup(inode); len(paths) > 0 {
			c.access.Unlock()
			return paths, true, nil
		}
		// Logging may reuse the snapshot, but a path rule must not interpret
		// this unsearched inode as an authoritative negative result.
		if !required {
			c.access.Unlock()
			return nil, false, nil
		}
	}
	// A scan that already walks procfs may have passed the process before it
	// opened this socket, so its miss is authoritative only for lookups that
	// joined it while it was pending. Logging lookups accept the running one.
	var scan *processPathScan
	pending := true
	if !required {
		if running, loaded := c.running[scope]; loaded {
			scan, pending = running, false
		}
	}
	if scan == nil {
		scan = c.scans[scope]
		if scan == nil {
			scan = &processPathScan{done: make(chan struct{})}
			c.scans[scope] = scan
			c.startScanLocked(scope, generation, scan)
		}
	}
	scanContext := c.ctx
	onJoinScan := c.onJoinScan
	c.access.Unlock()
	if onJoinScan != nil {
		onJoinScan(pending)
	}
	select {
	case <-ctx.Done():
		return nil, false, ctx.Err()
	case <-scanContext.Done():
		return nil, false, scanContext.Err()
	case <-scan.done:
		if err := ctx.Err(); err != nil {
			return nil, false, err
		}
		if err := scanContext.Err(); err != nil {
			return nil, false, err
		}
		if paths := scan.snapshot.paths.lookup(inode); len(paths) > 0 {
			return paths, true, nil
		}
		return nil, pending && scan.err == nil, scan.err
	}
}

// startScanLocked runs the scan now, or once the scope's previous scan is
// processPathScanInterval old. It stays pending until its procfs walk begins,
// so the walk starts after every lookup that joined it arrived and its result
// stays authoritative for them.
func (c *processPathCache) startScanLocked(scope uint32, generation uint64, scan *processPathScan) {
	now := c.now()
	start := now
	if last, loaded := c.scanStarts[scope]; loaded {
		if next := last.Add(c.scanInterval); next.After(start) {
			start = next
		}
	}
	if len(c.scanStarts) >= processPathCapacity {
		for key, last := range c.scanStarts {
			if now.Sub(last) >= c.scanInterval || len(c.scanStarts) >= processPathCapacity {
				delete(c.scanStarts, key)
			}
		}
	}
	c.scanStarts[scope] = start
	ctx, slot := c.ctx, c.scanSlot
	if delay := start.Sub(now); delay > 0 {
		time.AfterFunc(delay, func() { c.runScan(ctx, slot, scope, generation, scan) })
		return
	}
	go c.runScan(ctx, slot, scope, generation, scan)
}

func (c *processPathCache) runScan(ctx context.Context, slot chan struct{}, scope uint32, generation uint64, scan *processPathScan) {
	var (
		paths processPathIndex
		err   error
	)
	if err = acquireScanSlot(ctx, slot); err == nil {
		c.access.Lock()
		if !c.closed && generation == c.generation && c.scans[scope] == scan {
			delete(c.scans, scope)
			c.running[scope] = scan
		}
		c.access.Unlock()
		paths, err = c.build(ctx, scope)
		<-slot
	}
	c.access.Lock()
	defer c.access.Unlock()
	scan.snapshot = processPathSnapshot{paths, c.now().Add(processPathLifetime)}
	scan.err = err
	if !c.closed && generation == c.generation {
		if c.scans[scope] == scan {
			delete(c.scans, scope)
		}
		if c.running[scope] == scan {
			delete(c.running, scope)
		}
		if err == nil {
			if len(c.snapshots) >= processPathCapacity {
				c.evictSnapshotsLocked()
			}
			c.snapshots[scope] = scan.snapshot
		}
	}
	close(scan.done)
}

// acquireScanSlot waits for the procfs walk of another scope to finish, so
// lookups for many uids do not walk every process descriptor concurrently.
func acquireScanSlot(ctx context.Context, slot chan struct{}) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case slot <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (c *processPathCache) evictSnapshotsLocked() {
	now := c.now()
	for scope, entry := range c.snapshots {
		if !now.Before(entry.expires) {
			delete(c.snapshots, scope)
		}
	}
	for len(c.snapshots) >= processPathCapacity {
		for scope := range c.snapshots {
			delete(c.snapshots, scope)
			break
		}
	}
}

// The socket keeps the uid it was created with, while /proc reflects the
// current uid of the process, so a socket created before a privilege drop
// only appears under a scan of all users. On Android, netd chowns the DNS
// sockets it opens on behalf of an app to the app's uid, so such a scan
// would attribute them to netd.
func (c *processPathCache) scopes(uid uint32) []uint32 {
	if c.isAndroid {
		return []uint32{uid}
	}
	return []uint32{uid, processScanAllUsers}
}

func processPathNotFound(inode, uid uint32) error {
	return fmt.Errorf("%w: uid(%d), inode(%d)", ErrNotFound, uid, inode)
}

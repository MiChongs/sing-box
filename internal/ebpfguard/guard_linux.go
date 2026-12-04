//go:build with_ebpf && (linux || android)

package ebpfguard

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	commonEBPF "github.com/MiChongs/sing-ebpf"
	ebpfRuntime "github.com/MiChongs/sing-ebpf/runtime"
	E "github.com/sagernet/sing/common/exceptions"
)

const (
	// parentExitTimeout bounds the wait for the watched process to finish
	// exiting after the pipe reached end of file. Its descriptors, and with
	// them the instance slots and cgroup locks that prove ownership, are
	// released before it becomes a zombie.
	parentExitTimeout = 5 * time.Second
	parentExitPoll    = 20 * time.Millisecond
	// reclaimAttempts covers a lock or slot that is released a moment after
	// the pipe: reclaim is idempotent, so a second pass is cheap.
	reclaimAttempts = 3
	reclaimDelay    = 200 * time.Millisecond
)

var (
	// enabled is set by Main in an executable that can run as the guardian.
	// Library builds (libbox) never call Main, so they never spawn one.
	enabled bool

	access   sync.Mutex
	current  state
	writer   *os.File
	spawnErr error

	// Seams for tests.
	reclaimCgroup    = commonEBPF.ReclaimCgroup
	reclaimTCFilters = ebpfRuntime.ReclaimTCFilters
	executablePath   = "/proc/self/exe"
)

// Main runs the guardian and exits when this process is one. Call it first in
// main; it also marks the executable as able to start a guardian.
func Main() {
	value, isGuardian := os.LookupEnv(guardianEnvironment)
	if !isGuardian {
		enabled = true
		return
	}
	parent, err := strconv.Atoi(value)
	if err != nil {
		fmt.Fprintln(os.Stderr, "ebpf guardian: invalid parent pid:", value)
		os.Exit(2)
	}
	os.Exit(runGuardian(parent, os.NewFile(guardianStateFD, "ebpf-guardian-state")))
}

// WatchCgroup has the guardian reclaim the interception programs left on the
// cgroup if this process exits without detaching them. An empty path is the
// cgroup v2 root. Call it before attaching, so that no exit is unguarded.
func WatchCgroup(path string) error {
	access.Lock()
	defer access.Unlock()
	if slices.Contains(current.Cgroups, path) {
		return spawnErr
	}
	current.Cgroups = append(current.Cgroups, path)
	return publishLocked()
}

// WatchTC has the guardian reclaim the clsact filters left by this process.
func WatchTC() error {
	access.Lock()
	defer access.Unlock()
	if current.TC {
		return spawnErr
	}
	current.TC = true
	return publishLocked()
}

func publishLocked() error {
	if !enabled {
		return nil
	}
	if writer == nil {
		if err := spawnLocked(); err != nil {
			spawnErr = err
			return err
		}
	}
	content, err := json.Marshal(current)
	if err != nil {
		return err
	}
	// A line is far below PIPE_BUF, so the guardian never reads half of it.
	if _, err = writer.Write(append(content, '\n')); err != nil {
		// The guardian is gone; start another one with the full state.
		_ = writer.Close()
		writer = nil
		if err = spawnLocked(); err != nil {
			spawnErr = err
			return err
		}
		_, err = writer.Write(append(content, '\n'))
	}
	spawnErr = err
	return err
}

func spawnLocked() error {
	reader, pipeWriter, err := os.Pipe()
	if err != nil {
		return E.Cause(err, "create eBPF guardian pipe")
	}
	command := exec.Command(executablePath)
	command.Args = []string{os.Args[0]}
	command.Env = append(os.Environ(), guardianEnvironment+"="+strconv.Itoa(os.Getpid()))
	command.ExtraFiles = []*os.File{reader}
	command.Stderr = os.Stderr
	// A session of its own keeps terminal and process-group signals meant for
	// sing-box away from the guardian.
	command.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	err = command.Start()
	_ = reader.Close()
	if err != nil {
		_ = pipeWriter.Close()
		return E.Cause(err, "start eBPF guardian")
	}
	go func() { _ = command.Wait() }()
	writer = pipeWriter
	return nil
}

func runGuardian(parent int, input *os.File) int {
	// The guardian outlives sing-box: a write to a closed log pipe must fail
	// rather than kill it, and the stop signals a service manager sends to the
	// whole unit must not interrupt the reclaim.
	signal.Ignore(syscall.SIGPIPE, syscall.SIGHUP, syscall.SIGINT, syscall.SIGTERM, syscall.SIGQUIT)
	var watched state
	scanner := bufio.NewScanner(input)
	scanner.Buffer(make([]byte, 0, 4096), 1<<20)
	for scanner.Scan() {
		var next state
		if err := json.Unmarshal(scanner.Bytes(), &next); err != nil {
			fmt.Fprintln(os.Stderr, "ebpf guardian: invalid state:", err)
			continue
		}
		watched = next
	}
	_ = input.Close()
	if watched.empty() {
		return 0
	}
	waitParentExit(parent)
	var err error
	for attempt := range reclaimAttempts {
		if attempt > 0 {
			time.Sleep(reclaimDelay)
		}
		err = reclaim(watched)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "ebpf guardian: reclaim state of sing-box process", parent, "failed:", err)
		return 1
	}
	return 0
}

func reclaim(watched state) error {
	var errs []error
	for _, path := range watched.Cgroups {
		if err := reclaimCgroup(path); err != nil {
			name := path
			if name == "" {
				name = "cgroup v2 root"
			}
			errs = append(errs, E.Cause(err, "reclaim ", name))
		}
	}
	if watched.TC {
		if err := reclaimTCFilters(); err != nil {
			errs = append(errs, E.Cause(err, "reclaim TC filters"))
		}
	}
	return E.Errors(errs...)
}

// waitParentExit returns once the watched process is gone or a zombie. Its
// descriptors are closed by then.
func waitParentExit(parent int) {
	deadline := time.Now().Add(parentExitTimeout)
	for time.Now().Before(deadline) {
		if parentExited(parent) {
			return
		}
		time.Sleep(parentExitPoll)
	}
}

func parentExited(parent int) bool {
	content, err := os.ReadFile("/proc/" + strconv.Itoa(parent) + "/stat")
	if errors.Is(err, os.ErrNotExist) {
		return true
	}
	if err != nil {
		return false
	}
	// "pid (comm) state ...": comm may contain spaces and parentheses.
	end := strings.LastIndexByte(string(content), ')')
	if end < 0 || end+2 >= len(content) {
		return false
	}
	switch content[end+2] {
	case 'Z', 'X':
		return true
	}
	return false
}

//go:build with_ebpf && (linux || android)

package ebpfguard

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	commonEBPF "github.com/MiChongs/sing-ebpf"
	ebpfRuntime "github.com/MiChongs/sing-ebpf/runtime"
	E "github.com/sagernet/sing/common/exceptions"
)

// parentExitTimeout bounds the wait for the watched process to finish exiting
// after the pipe reached end of file. The pipe may close before the descriptors
// that prove ownership (instance slots, cgroup locks); all of them are closed
// once the process is a zombie.
const parentExitTimeout = 5 * time.Second

type provider struct {
	name    string
	reclaim func(argument string) error
}

// providers run in this order: interception first, so that nothing is
// redirected any more when the routes behind it go away.
var providers = []provider{
	{providerCgroup, commonEBPF.ReclaimCgroup},
	{providerTC, func(string) error { return ebpfRuntime.ReclaimTCFilters() }},
	{providerRoutes, func(string) error { return commonEBPF.ReclaimRedirectRoutes() }},
}

var (
	// enabled is set by Main. Library builds (libbox) never call it, so they
	// never start a guardian.
	enabled bool

	access     sync.Mutex
	pipe       *os.File
	registered = make(map[string]bool)
)

// Main runs the guardian and exits when this process is one. Call it first in
// main; it also marks the executable as able to start a guardian.
func Main() {
	value, isGuardian := os.LookupEnv(guardianEnvironment)
	if !isGuardian {
		enabled = true
		return
	}
	parent, _ := strconv.Atoi(value)
	os.Exit(runGuardian(parent, os.NewFile(3, "ebpf-guardian")))
}

// WatchCgroup registers the interception programs on the cgroup, the cgroup v2
// root for an empty path. Call it before attaching.
func WatchCgroup(path string) error {
	return register(providerCgroup, path)
}

// WatchTC registers the clsact filters of TC data planes.
func WatchTC() error {
	return register(providerTC, "")
}

// WatchRoutes registers the redirect prefix routes.
func WatchRoutes() error {
	return register(providerRoutes, "")
}

func register(name, argument string) error {
	if !enabled {
		return nil
	}
	line := name + " " + argument + "\n"
	access.Lock()
	defer access.Unlock()
	if registered[line] {
		return nil
	}
	if pipe == nil {
		guardianPipe, err := startGuardian()
		if err != nil {
			return E.Cause(err, "start eBPF guardian")
		}
		pipe = guardianPipe
	}
	if _, err := io.WriteString(pipe, line); err != nil {
		return E.Cause(err, "register eBPF ", name, " with the guardian")
	}
	registered[line] = true
	return nil
}

func startGuardian() (*os.File, error) {
	reader, writer, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	command := exec.Command("/proc/self/exe")
	command.Args = []string{os.Args[0]}
	command.Env = append(os.Environ(), guardianEnvironment+"="+strconv.Itoa(os.Getpid()))
	command.ExtraFiles = []*os.File{reader}
	command.Stderr = os.Stderr
	// A session of its own keeps terminal and process-group signals meant for
	// sing-box away from the guardian.
	command.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err = command.Start(); err != nil {
		_ = writer.Close()
		return nil, err
	}
	go command.Wait()
	return writer, nil
}

func runGuardian(parent int, input io.Reader) int {
	// The guardian outlives sing-box: a write to its closed log pipe must not
	// kill it, nor the stop signals a service manager sends to the whole unit.
	signal.Ignore(syscall.SIGPIPE, syscall.SIGHUP, syscall.SIGINT, syscall.SIGTERM, syscall.SIGQUIT)
	arguments := make(map[string][]string)
	scanner := bufio.NewScanner(input)
	for scanner.Scan() {
		name, argument, _ := strings.Cut(scanner.Text(), " ")
		arguments[name] = append(arguments[name], argument)
	}
	waitParentExit(parent)
	var errs []error
	for _, provider := range providers {
		for _, argument := range arguments[provider.name] {
			if err := provider.reclaim(argument); err != nil {
				errs = append(errs, E.Cause(err, "reclaim ", provider.name, " ", argument))
			}
		}
	}
	if err := E.Errors(errs...); err != nil {
		fmt.Fprintln(os.Stderr, "ebpf guardian of sing-box process", parent, ":", err)
		return 1
	}
	return 0
}

func waitParentExit(parent int) {
	deadline := time.Now().Add(parentExitTimeout)
	for !parentExited(parent) && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
}

// parentExited reports whether the process is gone or a zombie.
func parentExited(parent int) bool {
	content, err := os.ReadFile("/proc/" + strconv.Itoa(parent) + "/stat")
	if err != nil {
		return os.IsNotExist(err)
	}
	// "pid (comm) state ...": comm may contain spaces and parentheses.
	end := strings.LastIndexByte(string(content), ')')
	return end >= 0 && end+2 < len(content) && (content[end+2] == 'Z' || content[end+2] == 'X')
}

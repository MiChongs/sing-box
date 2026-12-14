//go:build with_ebpf && (linux || android)

package ebpfguard

import (
	"bufio"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	commonEBPF "github.com/MiChongs/sing-ebpf"
	"github.com/sagernet/netlink"

	"golang.org/x/sys/unix"
)

// The privileged test needs an owner that dies without closing. It is played by
// the test binary in a child process, which installs redirect routes the way an
// inbound does and is then killed: it stands for an earlier sing-box that
// crashed. ebpfguard itself never starts a process.
const (
	ownerRoleEnvironment  = "SING_BOX_EBPF_GUARD_TEST_OWNER"
	ownerNetnsEnvironment = "SING_BOX_EBPF_GUARD_TEST_NETNS"
)

var ownerPrefix = netip.MustParsePrefix("198.18.250.0/24")

func TestMain(m *testing.M) {
	if os.Getenv(ownerRoleEnvironment) != "" {
		os.Exit(runOwner())
	}
	os.Exit(m.Run())
}

func runOwner() int {
	runtime.LockOSThread()
	if err := enterNetworkNamespace(os.Getenv(ownerNetnsEnvironment)); err != nil {
		fmt.Println("error:", err)
		return 1
	}
	routes, err := commonEBPF.NewLocalRouteSet([]netip.Prefix{ownerPrefix})
	if err != nil {
		fmt.Println("error:", err)
		return 1
	}
	fmt.Println("ready")
	time.Sleep(time.Minute)
	// The set holds the slot that proves the routes alive; keep it reachable
	// until the parent kills this process.
	runtime.KeepAlive(routes)
	return 0
}

func enterNetworkNamespace(path string) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	return unix.Setns(int(file.Fd()), unix.CLONE_NEWNET)
}

// TestReconcileReclaimsRoutesOfKilledOwner runs the real reclaim against real
// kernel state, in a network namespace of its own: routes of a live owner are
// left alone, the same routes survive the owner's SIGKILL, and reconciling
// removes them without starting a process.
func TestReconcileReclaimsRoutesOfKilledOwner(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to install routes in a private network namespace")
	}
	// Never unlocked: the thread leaves the private namespace by exiting with
	// the test goroutine.
	runtime.LockOSThread()
	if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
		t.Skip("cannot create a network namespace: ", err)
	}
	loopback, err := netlink.LinkByName("lo")
	if err != nil {
		t.Fatal(err)
	}
	if err = netlink.LinkSetUp(loopback); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		reconciled.reset()
		enabled.Store(false)
	})

	owner := startOwner(t, "/proc/"+strconv.Itoa(os.Getpid())+"/task/"+strconv.Itoa(unix.Gettid())+"/ns/net")
	if !hasOwnerRoute(t) {
		t.Fatal("the owner did not install its redirect route")
	}
	if err = reclaim(kindRoutes, ""); err != nil {
		t.Fatal(err)
	}
	if !hasOwnerRoute(t) {
		t.Fatal("reclaim removed the redirect route of a live owner")
	}

	if err = owner.Process.Signal(syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	_ = owner.Wait()
	if !hasOwnerRoute(t) {
		t.Fatal("the redirect route went away with its owner, so this test proves nothing")
	}

	Enable()
	if err = ReconcileRoutes(); err != nil {
		t.Fatal(err)
	}
	if hasOwnerRoute(t) {
		t.Fatal("the redirect route of the killed owner survived reconciling")
	}
	if children := childProcesses(t); len(children) > 0 {
		t.Fatalf("reconciling left child processes %q", children)
	}
}

func startOwner(t *testing.T, networkNamespace string) *exec.Cmd {
	t.Helper()
	owner := exec.Command(os.Args[0], "-test.run=^$")
	owner.Env = append(os.Environ(), ownerRoleEnvironment+"=1", ownerNetnsEnvironment+"="+networkNamespace)
	owner.Stderr = os.Stderr
	stdout, err := owner.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = owner.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = owner.Process.Kill()
		_ = owner.Wait()
	})
	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil || strings.TrimSpace(line) != "ready" {
		t.Fatalf("owner did not start: %q %v", line, err)
	}
	return owner
}

func hasOwnerRoute(t *testing.T) bool {
	t.Helper()
	routes, err := netlink.RouteListFiltered(
		unix.AF_INET,
		&netlink.Route{Table: unix.RT_TABLE_LOCAL},
		netlink.RT_FILTER_TABLE,
	)
	if err != nil {
		t.Fatal(err)
	}
	for _, route := range routes {
		if route.Dst != nil && route.Dst.String() == ownerPrefix.String() {
			return true
		}
	}
	return false
}

// childProcesses lists the children of every thread of this process, where the
// kernel exposes them.
func childProcesses(t *testing.T) []string {
	t.Helper()
	files, err := filepath.Glob("/proc/self/task/*/children")
	if err != nil {
		t.Fatal(err)
	}
	var children []string
	for _, name := range files {
		content, readErr := os.ReadFile(name)
		if readErr != nil {
			continue
		}
		children = append(children, strings.Fields(string(content))...)
	}
	return children
}

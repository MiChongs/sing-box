//go:build with_ebpf && (linux || android)

package ebpfguard

import (
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// recorder stands in for the reclaimers: it records each call as the kind and
// its argument, and fails a call once for every error queued for it.
type recorder struct {
	calls    []string
	failures map[string][]error
}

func useRecorder(t *testing.T) *recorder {
	t.Helper()
	r := &recorder{failures: make(map[string][]error)}
	savedReclaimers, savedDetect := reclaimers, detectCgroup2Root
	for k := range kindCount {
		reclaimers[k] = func(argument string) error {
			call := k.String() + " " + argument
			r.calls = append(r.calls, call)
			if queued := r.failures[call]; len(queued) > 0 {
				r.failures[call] = queued[1:]
				return queued[0]
			}
			return nil
		}
	}
	detectCgroup2Root = func() (string, error) { return "/sys/fs/cgroup", nil }
	t.Cleanup(func() {
		reclaimers, detectCgroup2Root = savedReclaimers, savedDetect
		reconciled.reset()
		enabled.Store(false)
	})
	return r
}

func (r *recorder) expect(t *testing.T, want ...string) {
	t.Helper()
	if !slices.Equal(r.calls, want) {
		t.Fatalf("reclaim calls = %q, want %q", r.calls, want)
	}
}

func mustSucceed(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestReconcileRunsOncePerKind(t *testing.T) {
	r := useRecorder(t)
	Enable()
	mustSucceed(t, ReconcileCgroup("/sys/fs/cgroup/test"))
	mustSucceed(t, ReconcileCgroup("/sys/fs/cgroup/test/"))
	mustSucceed(t, ReconcileCgroup(""))
	mustSucceed(t, ReconcileRoutes())
	mustSucceed(t, ReconcileTC())
	mustSucceed(t, ReconcileTC())
	mustSucceed(t, ReconcileLocalnet())
	mustSucceed(t, ReconcileRoutes())
	mustSucceed(t, ReconcileLocalnet())
	mustSucceed(t, ReconcileCgroup(""))
	r.expect(t,
		"cgroup programs /sys/fs/cgroup/test",
		"cgroup programs ",
		"redirect routes ",
		"TC filters ",
		"route_localnet settings ",
	)
}

// Library builds and inbound tests never call Enable, and must not touch the
// kernel state of the machine they run on.
func TestReconcileDoesNothingUntilEnabled(t *testing.T) {
	r := useRecorder(t)
	mustSucceed(t, ReconcileCgroup(""))
	mustSucceed(t, ReconcileTC())
	mustSucceed(t, ReconcileRoutes())
	mustSucceed(t, ReconcileLocalnet())
	r.expect(t)
}

// A failure is reported and not remembered, so the next inbound that starts
// tries again; a success is remembered.
func TestReconcileRetriesAfterFailure(t *testing.T) {
	r := useRecorder(t)
	r.failures["TC filters "] = []error{errors.New("netlink busy")}
	Enable()
	err := ReconcileTC()
	if err == nil || !strings.Contains(err.Error(), "netlink busy") || !strings.Contains(err.Error(), "TC filters") {
		t.Fatalf("error = %v, want the TC failure with its kind", err)
	}
	mustSucceed(t, ReconcileTC())
	mustSucceed(t, ReconcileTC())
	r.expect(t, "TC filters ", "TC filters ")
}

func TestReclaimAllSweepsInOrderEveryTime(t *testing.T) {
	r := useRecorder(t)
	mustSucceed(t, ReclaimAll("/sys/fs/cgroup/b/", "/sys/fs/cgroup/a"))
	mustSucceed(t, ReclaimAll("/sys/fs/cgroup/b/", "/sys/fs/cgroup/a"))
	sweep := []string{
		"cgroup programs /sys/fs/cgroup/b",
		"cgroup programs /sys/fs/cgroup/a",
		"TC filters ",
		"redirect routes ",
		"route_localnet settings ",
	}
	r.expect(t, slices.Concat(sweep, sweep)...)
}

// One kind failing does not stop the others: interception that could not be
// reclaimed is no reason to leave routes behind.
func TestReclaimAllTriesEveryKind(t *testing.T) {
	r := useRecorder(t)
	r.failures["cgroup programs "] = []error{errors.New("cgroup busy")}
	r.failures["TC filters "] = []error{errors.New("netlink busy")}
	err := ReclaimAll()
	if err == nil || !strings.Contains(err.Error(), "cgroup busy") || !strings.Contains(err.Error(), "netlink busy") {
		t.Fatalf("error = %v, want both failures", err)
	}
	r.expect(t, "cgroup programs ", "TC filters ", "redirect routes ", "route_localnet settings ")
}

func TestReclaimAllSkipsCgroupWithoutHierarchy(t *testing.T) {
	r := useRecorder(t)
	detectCgroup2Root = func() (string, error) { return "", os.ErrNotExist }
	mustSucceed(t, ReclaimAll())
	r.expect(t, "TC filters ", "redirect routes ", "route_localnet settings ")
}

// The package must not start a process: no guardian, no helper, nothing that
// forks. The rule is checked on the source so that it cannot come back
// unnoticed.
func TestPackageStartsNoProcess(t *testing.T) {
	forbiddenImports := []string{"os/exec"}
	forbiddenCalls := []string{"os.StartProcess", "syscall.ForkExec", "syscall.StartProcess", "syscall.Exec", "unix.Exec"}
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fileSet := token.NewFileSet()
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fileSet, name, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		for _, spec := range file.Imports {
			path, _ := strconv.Unquote(spec.Path.Value)
			if slices.Contains(forbiddenImports, path) {
				t.Errorf("%s imports %s", fileSet.Position(spec.Pos()), path)
			}
		}
		ast.Inspect(file, func(node ast.Node) bool {
			selector, isSelector := node.(*ast.SelectorExpr)
			if !isSelector {
				return true
			}
			if identifier, isIdentifier := selector.X.(*ast.Ident); isIdentifier {
				call := identifier.Name + "." + selector.Sel.Name
				if slices.Contains(forbiddenCalls, call) {
					t.Errorf("%s uses %s", fileSet.Position(selector.Pos()), call)
				}
			}
			return true
		})
	}
}

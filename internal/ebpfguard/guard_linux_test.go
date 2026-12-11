//go:build with_ebpf && (linux || android)

package ebpfguard

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

const (
	testRoleEnvironment   = "SING_BOX_EBPF_GUARD_TEST_ROLE"
	testOutputEnvironment = "SING_BOX_EBPF_GUARD_TEST_OUTPUT"
)

// TestMain lets the test binary play both sing-box (the host role) and the
// guardian it starts, which records its reclaim calls instead of making them.
func TestMain(m *testing.M) {
	if _, isGuardian := os.LookupEnv(guardianEnvironment); isGuardian {
		output := os.Getenv(testOutputEnvironment)
		record := func(line string) error {
			file, err := os.OpenFile(output, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
			if err != nil {
				return err
			}
			defer file.Close()
			_, err = fmt.Fprintln(file, line)
			return err
		}
		for index := range providers {
			name := providers[index].name
			providers[index].reclaim = func(argument string) error { return record(name + " " + argument) }
		}
		Main()
		return
	}
	if role := os.Getenv(testRoleEnvironment); role != "" {
		runTestHost(role)
		return
	}
	os.Exit(m.Run())
}

func runTestHost(role string) {
	Main()
	if role != "idle" {
		if err := WatchCgroup("/sys/fs/cgroup/test"); err != nil {
			fmt.Println("error:", err)
			os.Exit(1)
		}
		if err := WatchCgroup(""); err != nil {
			fmt.Println("error:", err)
			os.Exit(1)
		}
		// Registered out of order: the guardian runs providers in its own.
		if err := WatchRoutes(); err != nil {
			fmt.Println("error:", err)
			os.Exit(1)
		}
		if err := WatchTC(); err != nil {
			fmt.Println("error:", err)
			os.Exit(1)
		}
		if err := WatchTC(); err != nil {
			fmt.Println("error:", err)
			os.Exit(1)
		}
	}
	fmt.Println("ready")
	switch role {
	case "panic":
		go func() { panic("simulated crash") }()
		time.Sleep(time.Minute)
	case "exit", "idle":
		os.Exit(0)
	default:
		time.Sleep(time.Minute)
	}
}

func startTestHost(t *testing.T, role string) (*exec.Cmd, string) {
	t.Helper()
	output := t.TempDir() + "/reclaim.log"
	command := exec.Command(os.Args[0])
	command.Env = append(os.Environ(), testRoleEnvironment+"="+role, testOutputEnvironment+"="+output)
	stdout, err := command.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = command.Start(); err != nil {
		t.Fatal(err)
	}
	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil || strings.TrimSpace(line) != "ready" {
		_ = command.Process.Kill()
		_ = command.Wait()
		t.Fatalf("host did not start: %q %v", line, err)
	}
	return command, output
}

func waitReclaimed(t *testing.T, output string) []string {
	t.Helper()
	want := []string{"cgroup /sys/fs/cgroup/test", "cgroup ", "tc ", "routes "}
	deadline := time.Now().Add(15 * time.Second)
	var lines []string
	for time.Now().Before(deadline) {
		content, _ := os.ReadFile(output)
		lines = strings.Split(strings.TrimRight(string(content), "\n"), "\n")
		if slices.Equal(lines, want) {
			return lines
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("reclaim calls = %q, want %q", lines, want)
	return nil
}

func TestGuardianReclaimsAfterSIGKILL(t *testing.T) {
	command, output := startTestHost(t, "kill")
	if err := command.Process.Signal(syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	_ = command.Wait()
	waitReclaimed(t, output)
}

func TestGuardianReclaimsAfterPanic(t *testing.T) {
	command, output := startTestHost(t, "panic")
	if err := command.Wait(); err == nil {
		t.Fatal("host did not crash")
	}
	waitReclaimed(t, output)
}

// Reclaim only touches owners that are gone, so it also runs after a clean
// exit, where it covers a close that could not detach everything.
func TestGuardianReclaimsAfterCleanExit(t *testing.T) {
	command, output := startTestHost(t, "exit")
	if err := command.Wait(); err != nil {
		t.Fatal(err)
	}
	waitReclaimed(t, output)
}

// Nothing watched means no guardian at all.
func TestGuardianNotStartedWithoutState(t *testing.T) {
	command, output := startTestHost(t, "idle")
	if err := command.Wait(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(500 * time.Millisecond)
	if _, err := os.Stat(output); !os.IsNotExist(err) {
		t.Fatalf("a guardian ran without watched state: %v", err)
	}
}

func TestParentExitedReadsZombieState(t *testing.T) {
	if parentExited(os.Getpid()) {
		t.Fatal("the running test process is reported as exited")
	}
	if !parentExited(1 << 30) {
		t.Fatal("a pid that does not exist is reported as running")
	}
}

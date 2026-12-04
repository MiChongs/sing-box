package group

import (
	"context"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/common/smart"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
)

// panicStub panics in DialContext, as a buggy member would.
type panicStub struct{ smartStub }

func (s *panicStub) DialContext(context.Context, string, M.Socksaddr) (net.Conn, error) {
	s.dials.Add(1)
	panic("member dial bug")
}

// A panic in the selection logic must not end the process: the connection
// falls back to the members in declaration order.
func TestSmartSelectionPanicFallsBackToDeclarationOrder(t *testing.T) {
	first, second := &smartStub{tag: "first"}, &smartStub{tag: "second"}
	s := newTestSmart(t, first, second)
	// An inconsistent state makes selection index past the candidates.
	corrupt := *s.state.Load()
	corrupt.nodes = corrupt.nodes[:1]
	s.state.Store(&corrupt)
	before := smart.RecoveredPanics()
	tag, err := dialEcho(t, s, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	if tag != "first" {
		t.Fatalf("fallback dialed %q, want the first member", tag)
	}
	if smart.RecoveredPanics() == before {
		t.Fatal("the selection panic was not reported")
	}
}

// A member whose dial panics is treated as a failed dial: the next member
// serves the connection.
func TestSmartMemberDialPanicIsAFailedDial(t *testing.T) {
	broken := &panicStub{smartStub{tag: "broken"}}
	working := &smartStub{tag: "working"}
	s := newTestSmart(t, &broken.smartStub, working)
	// Swap the member after setup so the group dials the panicking one.
	st := *s.state.Load()
	st.outbounds = append(st.outbounds[:0:0], st.outbounds...)
	st.outbounds[0] = broken
	s.state.Store(&st)
	tag, err := dialEcho(t, s, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	if tag != "working" {
		t.Fatalf("dialed %q, want the working member", tag)
	}
	if broken.dials.Load() == 0 {
		t.Fatal("the panicking member was never dialed")
	}
}

// A maintenance pass that panics is logged and the loop keeps its schedule.
func TestSmartMaintenancePanicKeepsTheLoop(t *testing.T) {
	s := newTestSmart(t)
	s.taskCtx, s.taskCancel = context.WithCancel(context.Background())
	defer func() {
		s.taskCancel()
		s.tasks.Wait()
	}()
	var runs atomic.Int32
	s.runTask(time.Millisecond, time.Millisecond, func() {
		if runs.Add(1) == 1 {
			panic("maintenance bug")
		}
	})
	waitFor(t, func() bool { return runs.Load() >= 3 })
}

// A panic in a connection's accounting disables that accounting; the bytes
// still flow in both directions and the connection closes normally.
func TestSmartFeedbackPanicKeepsTraffic(t *testing.T) {
	client, server := net.Pipe()
	defer server.Close()
	go func() { _, _ = io.Copy(server, server) }()
	// An unpopulated feedback panics on first use.
	conn := &smartConn{ExtendedConn: bufio.NewExtendedConn(client), feedback: &smartFeedback{}}
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buffer := make([]byte, 4)
	if _, err := io.ReadFull(conn, buffer); err != nil {
		t.Fatal(err)
	}
	if string(buffer) != "ping" {
		t.Fatalf("read %q", buffer)
	}
	if !conn.feedback.broken.Load() {
		t.Fatal("the panicking feedback was not disabled")
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
}

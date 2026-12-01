package loops

import (
	"testing"
	"time"
)

func TestPanicRetriesButNormalReturnStops(t *testing.T) {
	var supervisor Supervisor
	stop := make(chan struct{})
	defer close(stop)
	calls := 0
	supervisor.run("worker", stop, func() {
		calls++
		if calls == 1 {
			panic("injected worker failure")
		}
	}, time.Millisecond, time.Millisecond)
	if stats := supervisor.Snapshot(); calls != 2 || stats["worker"].Count != 1 || stats["worker"].LastUnix == 0 {
		t.Fatalf("calls=%d, health=%+v", calls, stats)
	}
}

func TestStopInterruptsPanicBackoff(t *testing.T) {
	var supervisor Supervisor
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		supervisor.run("worker", stop, func() {
			close(stop)
			panic("worker failed during shutdown")
		}, time.Hour, time.Hour)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("shutdown waited for panic backoff")
	}
}

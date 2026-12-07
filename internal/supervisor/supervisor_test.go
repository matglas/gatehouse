package supervisor

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

// fake is a Component whose behaviour per invocation is supplied by the test.
type fake struct {
	name string

	mu        sync.Mutex
	calls     int
	shutdowns int

	runFn      func(ctx context.Context, call int) error
	shutdownFn func(ctx context.Context) error
}

func (f *fake) Name() string { return f.name }

func (f *fake) Run(ctx context.Context) error {
	f.mu.Lock()
	f.calls++
	n := f.calls
	f.mu.Unlock()
	if f.runFn != nil {
		return f.runFn(ctx, n)
	}
	<-ctx.Done()
	return nil
}

func (f *fake) Shutdown(ctx context.Context) error {
	f.mu.Lock()
	f.shutdowns++
	f.mu.Unlock()
	if f.shutdownFn != nil {
		return f.shutdownFn(ctx)
	}
	return nil
}

func (f *fake) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func (f *fake) shutdownCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.shutdowns
}

// testRestartError asks the supervisor to restart without backoff.
type testRestartError struct{}

func (testRestartError) Error() string          { return "restart requested" }
func (testRestartError) RestartRequested() bool { return true }

func fastSupervisor(components ...Component) *Supervisor {
	s := New(components...)
	s.backoffMin = 5 * time.Millisecond
	s.backoffMax = 20 * time.Millisecond
	s.shutdownTimeout = time.Second
	s.Logf = func(string, ...any) {}
	return s
}

func start(s *Supervisor, ctx context.Context) <-chan error {
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()
	return done
}

func waitStop(t *testing.T, done <-chan error) error {
	t.Helper()
	select {
	case err := <-done:
		return err
	case <-time.After(3 * time.Second):
		t.Fatal("supervisor did not stop")
		return nil
	}
}

func TestRestartAfterErrorAndNilExit(t *testing.T) {
	for _, tc := range []struct {
		name string
		fail error // nil means an unexpected clean return
	}{
		{name: "error", fail: errors.New("boom")},
		{name: "nil while alive", fail: nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			started := make(chan struct{}, 8)
			comp := &fake{
				name: "flaky",
				runFn: func(ctx context.Context, call int) error {
					started <- struct{}{}
					if call == 1 {
						return tc.fail
					}
					<-ctx.Done()
					return nil
				},
			}
			s := fastSupervisor(comp)

			ctx, cancel := context.WithCancel(context.Background())
			done := start(s, ctx)

			for i := 0; i < 2; i++ {
				select {
				case <-started:
				case <-time.After(2 * time.Second):
					t.Fatalf("component was not restarted (calls=%d)", comp.callCount())
				}
			}

			cancel()
			if err := waitStop(t, done); err != nil {
				t.Fatalf("Run returned %v, want nil", err)
			}
			if got := comp.callCount(); got < 2 {
				t.Fatalf("calls = %d, want at least 2", got)
			}
			if got := comp.shutdownCount(); got != 1 {
				t.Fatalf("shutdown calls = %d, want 1", got)
			}
		})
	}
}

func TestPanicIsRecoveredAndRestarted(t *testing.T) {
	started := make(chan struct{}, 8)
	comp := &fake{
		name: "panicky",
		runFn: func(ctx context.Context, call int) error {
			started <- struct{}{}
			if call == 1 {
				panic("kaboom")
			}
			<-ctx.Done()
			return nil
		},
	}
	s := fastSupervisor(comp)

	ctx, cancel := context.WithCancel(context.Background())
	done := start(s, ctx)

	for i := 0; i < 2; i++ {
		select {
		case <-started:
		case <-time.After(2 * time.Second):
			t.Fatalf("component was not restarted after panic (calls=%d)", comp.callCount())
		}
	}

	cancel()
	if err := waitStop(t, done); err != nil {
		t.Fatalf("Run returned %v, want nil", err)
	}
	if got := comp.callCount(); got < 2 {
		t.Fatalf("calls = %d, want at least 2", got)
	}
}

func TestRestartRequestSkipsBackoff(t *testing.T) {
	started := make(chan struct{}, 8)
	comp := &fake{
		name: "reconfiguring",
		runFn: func(ctx context.Context, call int) error {
			started <- struct{}{}
			if call == 1 {
				return testRestartError{}
			}
			<-ctx.Done()
			return nil
		},
	}
	s := fastSupervisor(comp)
	// Any backoff at all would blow the deadline; a restart request must not
	// wait for it.
	s.backoffMin = time.Hour
	s.backoffMax = time.Hour

	ctx, cancel := context.WithCancel(context.Background())
	done := start(s, ctx)

	for i := 0; i < 2; i++ {
		select {
		case <-started:
		case <-time.After(2 * time.Second):
			t.Fatalf("restart request waited for backoff (calls=%d)", comp.callCount())
		}
	}

	cancel()
	if err := waitStop(t, done); err != nil {
		t.Fatalf("Run returned %v, want nil", err)
	}
}

func TestNoRestartOnShutdown(t *testing.T) {
	comp := &fake{name: "steady"}
	s := fastSupervisor(comp)

	ctx, cancel := context.WithCancel(context.Background())
	done := start(s, ctx)

	// Wait until the component has entered Run.
	deadline := time.Now().Add(2 * time.Second)
	for comp.callCount() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("component never started")
		}
		time.Sleep(time.Millisecond)
	}

	cancel()
	if err := waitStop(t, done); err != nil {
		t.Fatalf("Run returned %v, want nil", err)
	}
	if got := comp.callCount(); got != 1 {
		t.Fatalf("calls = %d, want 1 (no restart after cancellation)", got)
	}
	if got := comp.shutdownCount(); got != 1 {
		t.Fatalf("shutdown calls = %d, want 1", got)
	}
}

func TestShutdownCalledForEveryComponent(t *testing.T) {
	a := &fake{name: "a"}
	b := &fake{name: "b"}
	s := fastSupervisor(a, b)

	ctx, cancel := context.WithCancel(context.Background())
	done := start(s, ctx)

	deadline := time.Now().Add(2 * time.Second)
	for a.callCount() == 0 || b.callCount() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("components never started")
		}
		time.Sleep(time.Millisecond)
	}

	cancel()
	if err := waitStop(t, done); err != nil {
		t.Fatalf("Run returned %v, want nil", err)
	}
	if a.shutdownCount() != 1 || b.shutdownCount() != 1 {
		t.Fatalf("shutdown calls = %d/%d, want 1/1", a.shutdownCount(), b.shutdownCount())
	}
}

func TestShutdownIsBounded(t *testing.T) {
	comp := &fake{
		name: "slow",
		shutdownFn: func(ctx context.Context) error {
			<-ctx.Done() // ignore the grace period
			return ctx.Err()
		},
	}
	s := New(comp)
	s.backoffMin = 5 * time.Millisecond
	s.backoffMax = 20 * time.Millisecond
	s.shutdownTimeout = 20 * time.Millisecond
	s.Logf = func(string, ...any) {}

	ctx, cancel := context.WithCancel(context.Background())
	done := start(s, ctx)

	deadline := time.Now().Add(2 * time.Second)
	for comp.callCount() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("component never started")
		}
		time.Sleep(time.Millisecond)
	}

	cancel()
	begin := time.Now()
	if err := waitStop(t, done); err != nil {
		t.Fatalf("Run returned %v, want nil", err)
	}
	if elapsed := time.Since(begin); elapsed > time.Second {
		t.Fatalf("shutdown took %s, want it bounded near 20ms", elapsed)
	}
}

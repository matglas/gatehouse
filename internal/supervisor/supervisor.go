// Package supervisor runs the long-lived gatehouse components (UI and executor)
// as supervised goroutines inside one process. A component that exits or panics
// while the process is still alive is restarted with exponential backoff; a
// signal stops every component with a bounded graceful shutdown.
package supervisor

import (
	"context"
	"errors"
	"fmt"
	"log"
	"sync"
	"time"
)

// Component is a supervised part of the process.
type Component interface {
	Name() string
	Run(ctx context.Context) error
	Shutdown(ctx context.Context) error
}

// restartRequested is implemented by a component error that asks for an
// immediate restart instead of exponential backoff, for example after applying
// a listen-address change. Components do not import this package; they only
// expose the method.
type restartRequested interface {
	RestartRequested() bool
}

func wantsRestart(err error) bool {
	var rr restartRequested
	return errors.As(err, &rr) && rr.RestartRequested()
}

const (
	defaultBackoffMin = time.Second
	defaultBackoffMax = 30 * time.Second
	defaultShutdown   = 5 * time.Second
	// restartResetAfter is how long a component must stay up before its
	// backoff is reset to the minimum. Without this a component that fails
	// after a long healthy run would wait the maximum delay.
	restartResetAfter = time.Minute
)

// Supervisor owns a set of components and their restart lifecycle.
type Supervisor struct {
	components []Component

	// Logf receives human-readable lifecycle lines. Nil falls back to the
	// standard logger.
	Logf func(format string, args ...any)

	// These fields are unexported so the production defaults stay fixed while
	// tests can shrink the delays.
	backoffMin      time.Duration
	backoffMax      time.Duration
	shutdownTimeout time.Duration
}

// New builds a supervisor for components.
func New(components ...Component) *Supervisor {
	return &Supervisor{components: components}
}

func (s *Supervisor) logf(format string, args ...any) {
	if s.Logf != nil {
		s.Logf(format, args...)
		return
	}
	log.Printf(format, args...)
}

func (s *Supervisor) minBackoff() time.Duration {
	if s.backoffMin > 0 {
		return s.backoffMin
	}
	return defaultBackoffMin
}

func (s *Supervisor) maxBackoff() time.Duration {
	if s.backoffMax > 0 {
		return s.backoffMax
	}
	return defaultBackoffMax
}

func (s *Supervisor) shutdownGrace() time.Duration {
	if s.shutdownTimeout > 0 {
		return s.shutdownTimeout
	}
	return defaultShutdown
}

// Run starts every component and blocks until ctx is cancelled. Components
// that fail are restarted in their own goroutine; on cancellation Run cancels
// the children, calls Shutdown on each, waits for every goroutine, and returns
// nil.
func (s *Supervisor) Run(ctx context.Context) error {
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var wg sync.WaitGroup
	for _, c := range s.components {
		wg.Add(1)
		go func(c Component) {
			defer wg.Done()
			s.supervise(runCtx, c)
		}(c)
	}

	<-ctx.Done()
	cancel()

	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), s.shutdownGrace())
	defer shutdownCancel()

	var swg sync.WaitGroup
	for _, c := range s.components {
		swg.Add(1)
		go func(c Component) {
			defer swg.Done()
			if err := c.Shutdown(shutdownCtx); err != nil {
				s.logf("%s: shutdown: %v", c.Name(), err)
			}
		}(c)
	}
	swg.Wait()

	wg.Wait()
	return nil
}

// supervise runs one component until the parent context is cancelled,
// restarting it with exponential backoff after any return.
func (s *Supervisor) supervise(ctx context.Context, c Component) {
	backoff := s.minBackoff()
	for {
		if ctx.Err() != nil {
			return
		}

		started := time.Now()
		err := runOnce(ctx, c)
		if ctx.Err() != nil {
			return
		}

		// A restart request is an expected handoff, not a failure: reset the
		// backoff and start again immediately.
		if wantsRestart(err) {
			s.logf("%s: restart requested; restarting now", c.Name())
			backoff = s.minBackoff()
			continue
		}

		if time.Since(started) >= restartResetAfter {
			backoff = s.minBackoff()
		}

		reason := "exited"
		if err != nil {
			reason = err.Error()
		}
		s.logf("%s: %s; restarting in %s", c.Name(), reason, backoff)

		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}

		backoff *= 2
		if max := s.maxBackoff(); backoff > max {
			backoff = max
		}
	}
}

// runOnce invokes Run with panic recovery so one broken component cannot take
// down the process.
func runOnce(ctx context.Context, c Component) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("panic: %v", r)
		}
	}()
	return c.Run(ctx)
}

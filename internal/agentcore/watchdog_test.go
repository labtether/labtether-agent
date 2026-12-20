package agentcore

import (
	"bytes"
	"context"
	"log"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestWatchdog_DetectsStuck(t *testing.T) {
	var buf bytes.Buffer
	log.SetOutput(&buf)
	defer log.SetOutput(os.Stderr)

	var counter atomic.Int64
	exited := make(chan int, 1)

	cfg := WatchdogConfig{
		HeartbeatCounter: &counter,
		CheckInterval:    10 * time.Millisecond,
		StuckThreshold:   30 * time.Millisecond,
		ExitFunc:         func(code int) { exited <- code },
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	go RunWatchdog(ctx, cfg)

	// Don't bump the counter — watchdog should detect stuck.
	select {
	case code := <-exited:
		if code != 11 {
			t.Fatalf("expected exit code 11, got %d", code)
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for watchdog stuck exit")
	}
	if !strings.Contains(buf.String(), "stuck") {
		t.Errorf("expected 'stuck' in log, got: %s", buf.String())
	}
}

func TestWatchdog_HealthyDoesNotExit(t *testing.T) {
	var counter atomic.Int64
	var exitCode atomic.Int32

	cfg := WatchdogConfig{
		HeartbeatCounter: &counter,
		CheckInterval:    10 * time.Millisecond,
		StuckThreshold:   100 * time.Millisecond,
		ExitFunc:         func(code int) { exitCode.Store(int32(code)) },
	}

	ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancel()

	// Bump counter periodically.
	go func() {
		for ctx.Err() == nil {
			counter.Add(1)
			time.Sleep(5 * time.Millisecond)
		}
	}()

	RunWatchdog(ctx, cfg)

	if exitCode.Load() != 0 {
		t.Fatalf("expected no exit, got code %d", exitCode.Load())
	}
}

// A long heartbeat setting (up to 10 minutes) must not look like a hung loop:
// the watchdog used to exit every ~6 minutes when the interval was over 5.
func TestWatchdog_LongHeartbeatIntervalDoesNotExit(t *testing.T) {
	var counter atomic.Int64
	var exitCode atomic.Int32

	cfg := WatchdogConfig{
		HeartbeatCounter:  &counter,
		HeartbeatInterval: func() time.Duration { return 60 * time.Millisecond },
		CheckInterval:     10 * time.Millisecond,
		StuckThreshold:    20 * time.Millisecond,
		ExitFunc:          func(code int) { exitCode.Store(int32(code)) },
	}

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	RunWatchdog(ctx, cfg)

	if exitCode.Load() != 0 {
		t.Fatalf("watchdog exited with code %d inside three heartbeat intervals", exitCode.Load())
	}
}

package engines

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

type fakeEngine struct {
	name      EngineName
	runFn     func(ctx context.Context, emit EventSink) error
	lastState EngineState
}

func (f *fakeEngine) Name() EngineName { return f.name }
func (f *fakeEngine) Start(ctx context.Context, emit EventSink) error {
	return f.runFn(ctx, emit)
}
func (f *fakeEngine) Status() EngineStatus {
	return EngineStatus{Name: f.name, State: f.lastState}
}

func TestManagerDeduplicatesAlertStorms(t *testing.T) {
	var count atomic.Int32
	mgr := NewManager(func(Alert) {
		count.Add(1)
	}, ManagerConfig{DedupWindow: 2 * time.Second})

	mgr.Register(&fakeEngine{
		name: EngineSigma,
		runFn: func(ctx context.Context, emit EventSink) error {
			for i := 0; i < 5; i++ {
				emit(NewAlert(
					EngineSigma,
					"SIGMA-T1059-001",
					"Encoded PowerShell",
					"",
					SeverityCritical,
					"HOST-01",
					[]string{"T1059.001"},
					map[string]any{"pid": 4242, "commandLine": "powershell -enc AAA"},
				))
			}
			// Different PID must NOT be deduplicated.
			emit(NewAlert(
				EngineSigma,
				"SIGMA-T1059-001",
				"Encoded PowerShell",
				"",
				SeverityCritical,
				"HOST-01",
				[]string{"T1059.001"},
				map[string]any{"pid": 9999, "commandLine": "powershell -enc BBB"},
			))
			return nil
		},
	})

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	mgr.Start(ctx)
	mgr.Wait()

	if got := count.Load(); got != 2 {
		t.Fatalf("expected 2 unique alerts after dedup, got %d", got)
	}
}

func TestManagerMarksUnavailableWithoutCrashLoop(t *testing.T) {
	var runs atomic.Int32
	mgr := NewManager(nil, ManagerConfig{InitialBackoff: 10 * time.Millisecond})
	mgr.Register(&fakeEngine{
		name: EngineOsquery,
		runFn: func(ctx context.Context, emit EventSink) error {
			runs.Add(1)
			return ErrUnavailable
		},
	})

	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	mgr.Start(ctx)
	mgr.Wait()

	if got := runs.Load(); got != 1 {
		t.Fatalf("expected unavailable engine to run once, ran %d times", got)
	}
}

func TestManagerRecoversPanic(t *testing.T) {
	var runs atomic.Int32
	mgr := NewManager(nil, ManagerConfig{InitialBackoff: 10 * time.Millisecond})
	mgr.Register(&fakeEngine{
		name: EngineSigma,
		runFn: func(ctx context.Context, emit EventSink) error {
			if runs.Add(1) == 1 {
				panic("simulated parser crash")
			}
			return nil
		},
	})

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	mgr.Start(ctx)
	mgr.Wait()

	if got := runs.Load(); got != 2 {
		t.Fatalf("expected supervisor to recover panic and restart once, ran %d times", got)
	}
}

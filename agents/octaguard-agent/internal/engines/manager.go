package engines

import (
	"context"
	"errors"
	"fmt"
	"log"
	"sync"
	"time"
)

// ErrUnavailable signals that an engine's optional external dependency (such as
// osqueryd/osqueryi) is not installed on this host. The manager records the
// engine as unavailable instead of crash-looping it.
var ErrUnavailable = errors.New("engine runtime unavailable on host")

// ManagerConfig configures engine supervision and alert deduplication.
type ManagerConfig struct {
	DedupWindow    time.Duration
	MaxBackoff     time.Duration
	InitialBackoff time.Duration
}

// Manager supervises registered detection engines, recovers panics, applies
// exponential restart backoff, tracks live health, and deduplicates alert storms.
type Manager struct {
	cfg     ManagerConfig
	mu      sync.RWMutex
	engines map[EngineName]Engine
	status  map[EngineName]EngineStatus
	dedup   map[string]time.Time
	sink    EventSink
	wg      sync.WaitGroup
}

// NewManager creates a Manager with sensible production defaults.
func NewManager(sink EventSink, cfg ManagerConfig) *Manager {
	if cfg.DedupWindow <= 0 {
		cfg.DedupWindow = 60 * time.Second
	}
	if cfg.InitialBackoff <= 0 {
		cfg.InitialBackoff = 2 * time.Second
	}
	if cfg.MaxBackoff <= 0 {
		cfg.MaxBackoff = 60 * time.Second
	}
	if sink == nil {
		sink = func(Alert) {}
	}
	return &Manager{
		cfg:     cfg,
		engines: make(map[EngineName]Engine),
		status:  make(map[EngineName]EngineStatus),
		dedup:   make(map[string]time.Time),
		sink:    sink,
	}
}

// Register adds an engine to the supervisor before Start is called.
func (m *Manager) Register(e Engine) {
	if e == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	name := e.Name()
	m.engines[name] = e
	m.status[name] = EngineStatus{
		Name:      name,
		State:     StateStarting,
		UpdatedAt: time.Now().UTC().Format(time.RFC3339),
	}
}

// Start launches every registered engine in its own supervised goroutine.
func (m *Manager) Start(ctx context.Context) {
	m.mu.RLock()
	list := make([]Engine, 0, len(m.engines))
	for _, e := range m.engines {
		list = append(list, e)
	}
	m.mu.RUnlock()

	for _, e := range list {
		eng := e
		m.wg.Add(1)
		go func() {
			defer m.wg.Done()
			m.supervise(ctx, eng)
		}()
	}
}

// Wait blocks until all engine goroutines have stopped after ctx cancellation.
func (m *Manager) Wait() {
	m.wg.Wait()
}

// Statuses returns a thread-safe snapshot of every registered engine's status.
func (m *Manager) Statuses() []EngineStatus {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]EngineStatus, 0, len(m.engines))
	for name, eng := range m.engines {
		s := eng.Status()
		tracked := m.status[name]
		s.AlertsEmitted = tracked.AlertsEmitted
		s.Restarts = tracked.Restarts
		if s.State == "" {
			s.State = tracked.State
		}
		if s.LastError == "" {
			s.LastError = tracked.LastError
		}
		if s.UpdatedAt == "" {
			s.UpdatedAt = tracked.UpdatedAt
		}
		out = append(out, s)
	}
	return out
}

func (m *Manager) supervise(ctx context.Context, eng Engine) {
	name := eng.Name()
	backoff := m.cfg.InitialBackoff

	for {
		if ctx.Err() != nil {
			m.updateStatus(name, StateStopped, "", false)
			return
		}

		m.updateStatus(name, StateRunning, "", false)
		err := m.runOnce(ctx, eng)

		if ctx.Err() != nil {
			m.updateStatus(name, StateStopped, "", false)
			return
		}
		if err == nil {
			m.updateStatus(name, StateStopped, "", false)
			return
		}
		if errors.Is(err, ErrUnavailable) {
			log.Printf("[engines:%s] marked unavailable: %v", name, err)
			m.updateStatus(name, StateUnavailable, err.Error(), false)
			return
		}

		log.Printf("[engines:%s] exited with error: %v (restarting in %s)", name, err, backoff)
		m.updateStatus(name, StateDegraded, err.Error(), true)

		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			m.updateStatus(name, StateStopped, "", false)
			return
		case <-timer.C:
		}
		backoff = min(backoff*2, m.cfg.MaxBackoff)
	}
}

func (m *Manager) runOnce(ctx context.Context, eng Engine) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("panic recovered: %v", r)
		}
	}()
	return eng.Start(ctx, func(a Alert) {
		m.handleAlert(a)
	})
}

func (m *Manager) handleAlert(a Alert) {
	key := a.DedupKey()
	now := time.Now()

	m.mu.Lock()
	// Prune expired entries opportunistically so memory stays bounded.
	if len(m.dedup) > 512 {
		for k, exp := range m.dedup {
			if now.After(exp) {
				delete(m.dedup, k)
			}
		}
	}
	if exp, seen := m.dedup[key]; seen && now.Before(exp) {
		m.mu.Unlock()
		return
	}
	m.dedup[key] = now.Add(m.cfg.DedupWindow)

	s := m.status[a.Engine]
	s.AlertsEmitted++
	s.UpdatedAt = now.UTC().Format(time.RFC3339)
	m.status[a.Engine] = s
	m.mu.Unlock()

	m.sink(a)
}

func (m *Manager) updateStatus(name EngineName, state EngineState, lastErr string, bumpRestart bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.status[name]
	s.Name = name
	s.State = state
	s.LastError = lastErr
	if bumpRestart {
		s.Restarts++
	}
	s.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	m.status[name] = s
}

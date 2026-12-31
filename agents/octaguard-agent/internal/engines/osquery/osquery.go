package osquery

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/octesy/octaguard-agent/internal/engines"
)

// Config configures the managed osquery adapter.
type Config struct {
	Hostname     string
	BinaryPath   string        // Optional explicit path to osqueryi / osqueryd
	SocketPath   string        // Optional path to osquery.em extension socket
	PollInterval time.Duration // Scheduled pack interval (defaults to 60s)
	QueryTimeout time.Duration // Per-query timeout (defaults to 8s)
}

// QueryPack defines a read-only allowlisted osquery drift check.
type QueryPack struct {
	Name        string
	RuleID      string
	Title       string
	Description string
	Severity    engines.Severity
	MITRE       []string
	SQL         string
	KeyFields   []string
}

// Runner executes a single osquery SQL statement and returns decoded JSON rows.
// Abstracted for deterministic unit testing without spawning external processes.
type Runner func(ctx context.Context, sql string) ([]map[string]string, error)

// Engine runs scheduled allowlisted osquery inventory & drift queries and emits
// normalized alerts whenever new unexpected rows appear relative to baseline.
type Engine struct {
	cfg        Config
	runner     Runner
	socketPath string
	binPath    string

	mu        sync.RWMutex
	baselines map[string]map[string]bool
	state     engines.EngineState
	detail    string
	lastErr   string
	updated   time.Time
}

// DefaultPacks returns the curated cross-platform osquery posture/drift queries.
func DefaultPacks(goos string) []QueryPack {
	packs := []QueryPack{
		{
			Name:        "listening_ports",
			RuleID:      "OSQ-PORT-DRIFT",
			Title:       "New Listening Network Port Detected",
			Description: "osquery detected a newly opened listening socket not present in host baseline.",
			Severity:    engines.SeverityMedium,
			MITRE:       []string{"T1049"},
			SQL:         "SELECT pid, port, protocol, address FROM listening_ports WHERE port > 0 LIMIT 200;",
			KeyFields:   []string{"port", "protocol", "address"},
		},
		{
			Name:        "startup_items",
			RuleID:      "OSQ-PERSIST-DRIFT",
			Title:       "New Persistence / Startup Item Detected",
			Description: "osquery detected a new autorun or startup entry that may establish persistence.",
			Severity:    engines.SeverityHigh,
			MITRE:       []string{"T1547"},
			SQL:         "SELECT name, path, type, status FROM startup_items LIMIT 200;",
			KeyFields:   []string{"name", "path"},
		},
		{
			Name:        "local_users",
			RuleID:      "OSQ-USER-DRIFT",
			Title:       "New Local Account Detected",
			Description: "osquery observed a newly created local user account on this endpoint.",
			Severity:    engines.SeverityHigh,
			MITRE:       []string{"T1136"},
			SQL:         "SELECT uid, username, shell, directory FROM users WHERE uid >= 500 OR username = 'root' LIMIT 200;",
			KeyFields:   []string{"username", "uid"},
		},
	}

	if goos == "linux" {
		packs = append(packs, QueryPack{
			Name:        "crontab",
			RuleID:      "OSQ-CRON-DRIFT",
			Title:       "New Scheduled Cron Job Detected",
			Description: "osquery detected a newly added crontab command.",
			Severity:    engines.SeverityMedium,
			MITRE:       []string{"T1053.003"},
			SQL:         "SELECT minute, hour, command, path FROM crontab LIMIT 100;",
			KeyFields:   []string{"path", "command"},
		})
	} else if goos == "darwin" {
		packs = append(packs, QueryPack{
			Name:        "launchd",
			RuleID:      "OSQ-LAUNCHD-DRIFT",
			Title:       "New macOS LaunchDaemon/Agent Detected",
			Description: "osquery detected a newly registered launchd plist entry.",
			Severity:    engines.SeverityHigh,
			MITRE:       []string{"T1543.004"},
			SQL:         "SELECT name, path, program, run_at_load FROM launchd LIMIT 150;",
			KeyFields:   []string{"name", "path"},
		})
	} else if goos == "windows" {
		packs = append(packs, QueryPack{
			Name:        "windows_services",
			RuleID:      "OSQ-SVC-DRIFT",
			Title:       "New Windows Service Registered",
			Description: "osquery detected a newly registered Windows service.",
			Severity:    engines.SeverityHigh,
			MITRE:       []string{"T1543.003"},
			SQL:         "SELECT name, path, start_type, status FROM services LIMIT 200;",
			KeyFields:   []string{"name", "path"},
		})
	}
	return packs
}

// New creates an osquery Engine using automatic socket/binary discovery.
func New(cfg Config) *Engine {
	if cfg.Hostname == "" {
		if h, err := os.Hostname(); err == nil {
			cfg.Hostname = h
		} else {
			cfg.Hostname = "unknown-host"
		}
	}
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = 60 * time.Second
	}
	if cfg.QueryTimeout <= 0 {
		cfg.QueryTimeout = 8 * time.Second
	}

	sock := discoverSocket(cfg.SocketPath)
	bin := discoverBinary(cfg.BinaryPath)

	e := &Engine{
		cfg:        cfg,
		socketPath: sock,
		binPath:    bin,
		baselines:  make(map[string]map[string]bool),
		state:      engines.StateStarting,
		updated:    time.Now().UTC(),
	}
	if bin != "" {
		e.runner = e.execCLIQuery
	}
	return e
}

// NewWithRunner creates an osquery Engine backed by a custom Runner (for unit tests).
func NewWithRunner(cfg Config, runner Runner) *Engine {
	e := New(cfg)
	e.runner = runner
	e.binPath = "mock-osqueryi"
	return e
}

func (e *Engine) Name() engines.EngineName {
	return engines.EngineOsquery
}

func (e *Engine) Status() engines.EngineStatus {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return engines.EngineStatus{
		Name:      engines.EngineOsquery,
		State:     e.state,
		Detail:    e.detail,
		LastError: e.lastErr,
		UpdatedAt: e.updated.Format(time.RFC3339),
	}
}

// Start discovers osqueryd/osqueryi, establishes initial baselines, and polls for drift.
// Returns engines.ErrUnavailable cleanly when osquery is not installed on the host.
func (e *Engine) Start(ctx context.Context, emit engines.EventSink) error {
	if e.runner == nil {
		msg := "osqueryi/osqueryd not detected on host (install osquery to enable SQL drift checks)"
		e.setState(engines.StateUnavailable, msg, msg)
		return fmt.Errorf("%w: %s", engines.ErrUnavailable, msg)
	}

	mode := fmt.Sprintf("cli (%s)", e.binPath)
	if e.socketPath != "" {
		mode = fmt.Sprintf("cli + daemon socket (%s)", e.socketPath)
	}
	e.setState(engines.StateRunning, mode, "")

	packs := DefaultPacks(runtime.GOOS)

	// Run initial baseline capture immediately on startup.
	if err := e.RunCycle(ctx, packs, emit); err != nil {
		e.setState(engines.StateDegraded, mode, err.Error())
	}

	ticker := time.NewTicker(e.cfg.PollInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			e.setState(engines.StateStopped, mode, "")
			return nil
		case <-ticker.C:
			if err := e.RunCycle(ctx, packs, emit); err != nil {
				e.setState(engines.StateDegraded, mode, err.Error())
			} else {
				e.setState(engines.StateRunning, mode, "")
			}
		}
	}
}

// RunCycle executes every pack once, initializes baseline on first run, and emits
// drift alerts only for newly observed keys thereafter.
func (e *Engine) RunCycle(ctx context.Context, packs []QueryPack, emit engines.EventSink) error {
	var firstErr error
	for _, pack := range packs {
		qctx, cancel := context.WithTimeout(ctx, e.cfg.QueryTimeout)
		rows, err := e.runner(qctx, pack.SQL)
		cancel()
		if err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("%s: %w", pack.Name, err)
			}
			continue
		}

		current := make(map[string]map[string]string, len(rows))
		for _, row := range rows {
			k := rowKey(row, pack.KeyFields)
			current[k] = row
		}

		e.mu.Lock()
		prev, hasBaseline := e.baselines[pack.Name]
		nextSet := make(map[string]bool, len(current))
		for k := range current {
			nextSet[k] = true
		}
		e.baselines[pack.Name] = nextSet
		e.mu.Unlock()

		// First cycle records the clean host baseline without alert noise.
		if !hasBaseline {
			continue
		}

		keys := make([]string, 0, len(current))
		for k := range current {
			if !prev[k] {
				keys = append(keys, k)
			}
		}
		sort.Strings(keys)

		for _, k := range keys {
			row := current[k]
			evidence := make(map[string]any, len(row)+2)
			evidence["pack"] = pack.Name
			evidence["key"] = k
			for rk, rv := range row {
				evidence[rk] = rv
			}
			emit(engines.NewAlert(
				engines.EngineOsquery,
				pack.RuleID,
				pack.Title,
				pack.Description,
				pack.Severity,
				e.cfg.Hostname,
				pack.MITRE,
				evidence,
			))
		}
	}
	return firstErr
}

func (e *Engine) execCLIQuery(ctx context.Context, sql string) ([]map[string]string, error) {
	// Strict read-only guard: only allow SELECT statements.
	if !strings.HasPrefix(strings.ToUpper(strings.TrimSpace(sql)), "SELECT ") {
		return nil, fmt.Errorf("refusing non-SELECT osquery statement")
	}

	cmd := exec.CommandContext(ctx, e.binPath, "--json", "--disable_extensions", sql)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("osqueryi failed: %v (%s)", err, strings.TrimSpace(stderr.String()))
	}

	var rows []map[string]string
	if err := json.Unmarshal(stdout.Bytes(), &rows); err != nil {
		return nil, fmt.Errorf("invalid osquery JSON output: %w", err)
	}
	return rows, nil
}

func (e *Engine) setState(state engines.EngineState, detail, lastErr string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.state = state
	e.detail = detail
	e.lastErr = lastErr
	e.updated = time.Now().UTC()
}

func rowKey(row map[string]string, fields []string) string {
	parts := make([]string, 0, len(fields))
	for _, f := range fields {
		parts = append(parts, fmt.Sprintf("%s=%s", f, strings.TrimSpace(row[f])))
	}
	return strings.Join(parts, "|")
}

func discoverBinary(override string) string {
	if override != "" {
		if _, err := os.Stat(override); err == nil {
			return override
		}
	}
	candidates := []string{"osqueryi"}
	if runtime.GOOS == "windows" {
		candidates = append(candidates, `C:\Program Files\osquery\osqueryi.exe`)
	} else if runtime.GOOS == "darwin" {
		candidates = append(candidates, "/opt/homebrew/bin/osqueryi", "/usr/local/bin/osqueryi")
	} else {
		candidates = append(candidates, "/usr/bin/osqueryi", "/usr/local/bin/osqueryi")
	}
	for _, c := range candidates {
		if p, err := exec.LookPath(c); err == nil {
			return p
		}
		if _, err := os.Stat(c); err == nil {
			return c
		}
	}
	return ""
}

func discoverSocket(override string) string {
	candidates := []string{}
	if override != "" {
		candidates = append(candidates, override)
	}
	if runtime.GOOS == "windows" {
		candidates = append(candidates, `\\.\pipe\osquery.em`)
	} else {
		candidates = append(candidates, "/var/osquery/osquery.em", "/tmp/osquery.em")
	}
	for _, c := range candidates {
		if runtime.GOOS == "windows" {
			if _, err := os.Stat(c); err == nil {
				return c
			}
			continue
		}
		if conn, err := net.DialTimeout("unix", c, 250*time.Millisecond); err == nil {
			_ = conn.Close()
			return c
		}
	}
	return ""
}

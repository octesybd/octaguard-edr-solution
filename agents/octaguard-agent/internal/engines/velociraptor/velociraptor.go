package velociraptor

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/octesy/octaguard-agent/internal/engines"
)

const defaultJobTimeout = 45 * time.Second

// ArtifactSpec defines a strictly allowlisted forensic VQL artifact that the
// OctaGuard agent may execute on demand without arbitrary shell/VQL injection.
type ArtifactSpec struct {
	ID          string
	Title       string
	Description string
	Severity    engines.Severity
	MITRE       []string
	Platforms   []string
}

// AllowedArtifacts is the immutable allowlist of approved Velociraptor artifacts.
var AllowedArtifacts = map[string]ArtifactSpec{
	"Windows.System.Services": {
		ID:          "Windows.System.Services",
		Title:       "Windows Services Persistence Triage",
		Description: "Collects installed Windows services, binary paths, and start modes.",
		Severity:    engines.SeverityMedium,
		MITRE:       []string{"T1543.003"},
		Platforms:   []string{"windows"},
	},
	"Windows.Registry.RunKeys": {
		ID:          "Windows.Registry.RunKeys",
		Title:       "Windows Registry Run Keys Triage",
		Description: "Enumerates HKLM/HKCU Run and RunOnce autorun entries.",
		Severity:    engines.SeverityHigh,
		MITRE:       []string{"T1547.001"},
		Platforms:   []string{"windows"},
	},
	"Linux.Sys.Crontab": {
		ID:          "Linux.Sys.Crontab",
		Title:       "Linux Crontab Persistence Triage",
		Description: "Collects user and system cron schedules for persistence hunting.",
		Severity:    engines.SeverityMedium,
		MITRE:       []string{"T1053.003"},
		Platforms:   []string{"linux"},
	},
	"Linux.Network.NetstatEnriched": {
		ID:          "Linux.Network.NetstatEnriched",
		Title:       "Linux Enriched Socket Snapshot",
		Description: "Snapshots active network sockets mapped to owning PIDs and binaries.",
		Severity:    engines.SeverityInfo,
		MITRE:       []string{"T1049"},
		Platforms:   []string{"linux"},
	},
	"MacOS.Launchd.Items": {
		ID:          "MacOS.Launchd.Items",
		Title:       "macOS LaunchAgents & LaunchDaemons Triage",
		Description: "Collects launchd persistence plists and target executables.",
		Severity:    engines.SeverityMedium,
		MITRE:       []string{"T1543.001", "T1543.004"},
		Platforms:   []string{"darwin"},
	},
	"Generic.Client.Info": {
		ID:          "Generic.Client.Info",
		Title:       "Endpoint Forensic Host Summary",
		Description: "Gathers OS build, architecture, uptime, and memory inventory.",
		Severity:    engines.SeverityInfo,
		MITRE:       []string{"T1082"},
		Platforms:   []string{"windows", "linux", "darwin"},
	},
}

// CommandRunner abstracts shelling out to the standalone `velociraptor` binary
// (always invoked directly without a shell) so unit tests can mock outputs.
type CommandRunner func(ctx context.Context, binary string, args ...string) ([]byte, error)

// Config configures the Phase 4 Velociraptor VQL forensic engine.
type Config struct {
	Hostname   string
	BinaryPath string
	JobTimeout time.Duration
	Runner     CommandRunner
}

// Engine executes strictly allowlisted on-demand Velociraptor artifacts and
// emits normalized triage alerts routed to the FIM / Forensics module.
type Engine struct {
	cfg     Config
	mu      sync.RWMutex
	binPath string
	status  engines.EngineStatus
}

func New(cfg Config) *Engine {
	if cfg.Hostname == "" {
		cfg.Hostname = "unknown-host"
	}
	if cfg.JobTimeout <= 0 {
		cfg.JobTimeout = defaultJobTimeout
	}
	if cfg.Runner == nil {
		cfg.Runner = defaultExecRunner
	}
	return &Engine{
		cfg: cfg,
		status: engines.EngineStatus{
			Name:      engines.EngineVelociraptor,
			State:     engines.StateStarting,
			Detail:    "locating velociraptor binary",
			UpdatedAt: time.Now().UTC().Format(time.RFC3339),
		},
	}
}

func (e *Engine) Name() engines.EngineName { return engines.EngineVelociraptor }

func (e *Engine) Status() engines.EngineStatus {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.status
}

func (e *Engine) setStatus(state engines.EngineState, detail, lastErr string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.status.State = state
	e.status.Detail = detail
	e.status.LastError = lastErr
	e.status.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
}

func (e *Engine) resolveBinary() (string, error) {
	if strings.TrimSpace(e.cfg.BinaryPath) != "" {
		return e.cfg.BinaryPath, nil
	}
	candidates := []string{"velociraptor"}
	if runtime.GOOS == "windows" {
		candidates = []string{"velociraptor.exe", `C:\Program Files\Velociraptor\velociraptor.exe`}
	}
	for _, c := range candidates {
		if p, err := exec.LookPath(c); err == nil {
			return p, nil
		}
	}
	return "", fmt.Errorf("%w: velociraptor binary not found in PATH", engines.ErrUnavailable)
}

// Start verifies the Velociraptor binary and waits idle for on-demand RunArtifact calls.
func (e *Engine) Start(ctx context.Context, _ engines.EventSink) error {
	bin, err := e.resolveBinary()
	if err != nil {
		e.setStatus(engines.StateUnavailable, "velociraptor binary not installed", err.Error())
		return err
	}
	e.mu.Lock()
	e.binPath = bin
	e.mu.Unlock()

	e.setStatus(engines.StateRunning, fmt.Sprintf("ready (%d allowlisted artifacts)", len(AllowedArtifacts)), "")
	<-ctx.Done()
	e.setStatus(engines.StateStopped, "stopped", "")
	return nil
}

// RunArtifact executes an allowlisted forensic artifact and emits a normalized
// triage alert containing parsed JSON/JSONL evidence rows.
func (e *Engine) RunArtifact(ctx context.Context, artifactID string, emit engines.EventSink) (int, error) {
	id := strings.TrimSpace(artifactID)
	spec, ok := AllowedArtifacts[id]
	if !ok {
		return 0, fmt.Errorf("artifact %q is not in the OctaGuard VQL allowlist", id)
	}

	e.mu.RLock()
	bin := e.binPath
	e.mu.RUnlock()
	if bin == "" {
		resolved, err := e.resolveBinary()
		if err != nil {
			return 0, err
		}
		bin = resolved
	}

	jobCtx, cancel := context.WithTimeout(ctx, e.cfg.JobTimeout)
	defer cancel()

	// Shell-free invocation passing strict static flags + allowlisted artifact ID.
	args := []string{"artifacts", "collect", spec.ID, "--format", "jsonl"}
	out, err := e.cfg.Runner(jobCtx, bin, args...)
	if err != nil {
		return 0, fmt.Errorf("velociraptor artifact %s failed: %w", spec.ID, err)
	}

	rows := parseJSONRows(out, 25)
	if emit != nil {
		emit(engines.NewAlert(
			engines.EngineVelociraptor,
			"VQL-"+spec.ID,
			spec.Title,
			fmt.Sprintf("Collected %d forensic records via %s on %s", len(rows), spec.ID, e.cfg.Hostname),
			spec.Severity,
			e.cfg.Hostname,
			spec.MITRE,
			map[string]any{
				"artifactId":  spec.ID,
				"recordCount": len(rows),
				"sampleRows":  rows,
			},
		))
	}
	return len(rows), nil
}

func defaultExecRunner(ctx context.Context, binary string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, binary, args...)
	return cmd.Output()
}

func parseJSONRows(raw []byte, maxRows int) []map[string]any {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil
	}

	// Support either a JSON array output or JSON Lines (JSONL).
	if trimmed[0] == '[' {
		var arr []map[string]any
		if err := json.Unmarshal(trimmed, &arr); err == nil {
			if len(arr) > maxRows {
				arr = arr[:maxRows]
			}
			return arr
		}
	}

	var rows []map[string]any
	scanner := bufio.NewScanner(bytes.NewReader(trimmed))
	scanner.Buffer(make([]byte, 0, 16*1024), 512*1024)
	for scanner.Scan() && len(rows) < maxRows {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var obj map[string]any
		if err := json.Unmarshal(line, &obj); err == nil {
			rows = append(rows, obj)
		}
	}
	return rows
}

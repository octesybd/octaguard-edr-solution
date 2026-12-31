package falco

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/octesy/octaguard-agent/internal/engines"
)

var mitreTagRegex = regexp.MustCompile(`(?i)\bT\d{4}(?:\.\d{3})?\b`)

// Config configures the Linux Falco eBPF JSON alert stream tailer.
type Config struct {
	Hostname       string
	LogPath        string        // Optional explicit path to Falco JSON output file
	CheckpointPath string        // Optional byte-offset checkpoint file
	PollInterval   time.Duration // Tail poll interval (defaults to 2s)
	SeekEOFOnStart bool          // Skip stale historical lines on initial startup
}

type falcoEvent struct {
	Output       string         `json:"output"`
	Priority     string         `json:"priority"`
	Rule         string         `json:"rule"`
	Time         string         `json:"time"`
	Source       string         `json:"source"`
	Tags         []string       `json:"tags"`
	OutputFields map[string]any `json:"output_fields"`
}

// Engine tails Falco's JSON alert stream (Linux eBPF/modern-bpf runtime security)
// and emits normalized OctaGuard alerts routed to the MITRE ATT&CK module.
type Engine struct {
	cfg     Config
	logPath string

	mu      sync.RWMutex
	state   engines.EngineState
	detail  string
	lastErr string
	updated time.Time
}

// New creates a Falco eBPF alert tailer. Outside Linux it marks itself unavailable
// cleanly unless an explicit LogPath is provided (e.g. replayed logs or unit tests).
func New(cfg Config) *Engine {
	if cfg.Hostname == "" {
		if h, err := os.Hostname(); err == nil {
			cfg.Hostname = h
		} else {
			cfg.Hostname = "unknown-host"
		}
	}
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = 2 * time.Second
	}
	return &Engine{
		cfg:     cfg,
		logPath: discoverFalcoLog(cfg.LogPath),
		state:   engines.StateStarting,
		updated: time.Now().UTC(),
	}
}

func (e *Engine) Name() engines.EngineName {
	return engines.EngineFalco
}

func (e *Engine) Status() engines.EngineStatus {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return engines.EngineStatus{
		Name:      engines.EngineFalco,
		State:     e.state,
		Detail:    e.detail,
		LastError: e.lastErr,
		UpdatedAt: e.updated.Format(time.RFC3339),
	}
}

// ParseLine parses one Falco JSON alert line into an engines.Alert.
func (e *Engine) ParseLine(line string) (engines.Alert, bool) {
	var ev falcoEvent
	if err := json.Unmarshal([]byte(line), &ev); err != nil {
		return engines.Alert{}, false
	}
	ruleName := strings.TrimSpace(ev.Rule)
	if ruleName == "" {
		return engines.Alert{}, false
	}

	h := sha256.Sum256([]byte(strings.ToLower(ruleName)))
	ruleID := fmt.Sprintf("FALCO-%s", strings.ToUpper(hex.EncodeToString(h[:4])))

	evidence := make(map[string]any, 10)
	if ev.Source != "" {
		evidence["source"] = ev.Source
	}
	if ev.Output != "" {
		evidence["output"] = ev.Output
	}
	if ev.OutputFields != nil {
		mappings := map[string]string{
			"proc.pid":             "pid",
			"proc.name":            "process",
			"proc.cmdline":         "commandLine",
			"user.name":            "username",
			"container.name":       "container",
			"container.image.repo": "image",
			"fd.name":              "path",
			"evt.type":             "syscall",
		}
		for srcKey, dstKey := range mappings {
			if v, ok := ev.OutputFields[srcKey]; ok && v != nil {
				evidence[dstKey] = v
			}
		}
	}

	return engines.NewAlert(
		engines.EngineFalco,
		ruleID,
		ruleName,
		ev.Output,
		mapPriority(ev.Priority),
		e.cfg.Hostname,
		extractMITRE(ev.Tags),
		evidence,
	), true
}

// Start tails Falco's JSON alert log. On non-Linux hosts without an explicit
// LogPath override, it returns engines.ErrUnavailable without crash-looping.
func (e *Engine) Start(ctx context.Context, emit engines.EventSink) error {
	if runtime.GOOS != "linux" && e.cfg.LogPath == "" {
		msg := "Falco eBPF runtime engine is Linux-only"
		e.setState(engines.StateUnavailable, msg, msg)
		return fmt.Errorf("%w: %s", engines.ErrUnavailable, msg)
	}
	if e.logPath == "" {
		msg := "Falco JSON alert log not found (enable json_output in falco.yaml or set --falco-log)"
		e.setState(engines.StateUnavailable, msg, msg)
		return fmt.Errorf("%w: %s", engines.ErrUnavailable, msg)
	}

	detail := fmt.Sprintf("tailing %s (eBPF)", filepath.Base(e.logPath))
	e.setState(engines.StateRunning, detail, "")

	tailer := engines.NewFileTailer(e.logPath, e.cfg.CheckpointPath)
	tailer.Init(e.cfg.SeekEOFOnStart)

	ticker := time.NewTicker(e.cfg.PollInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			e.setState(engines.StateStopped, detail, "")
			return nil
		case <-ticker.C:
			err := tailer.ReadNew(func(line string) {
				if alert, ok := e.ParseLine(line); ok {
					emit(alert)
				}
			})
			if err != nil {
				e.setState(engines.StateDegraded, detail, err.Error())
			} else {
				e.setState(engines.StateRunning, detail, "")
			}
		}
	}
}

func (e *Engine) setState(state engines.EngineState, detail, lastErr string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.state = state
	e.detail = detail
	e.lastErr = lastErr
	e.updated = time.Now().UTC()
}

func mapPriority(p string) engines.Severity {
	switch strings.ToUpper(strings.TrimSpace(p)) {
	case "EMERGENCY", "ALERT", "CRITICAL":
		return engines.SeverityCritical
	case "ERROR":
		return engines.SeverityHigh
	case "WARNING":
		return engines.SeverityMedium
	case "NOTICE":
		return engines.SeverityLow
	default:
		return engines.SeverityInfo
	}
}

func extractMITRE(tags []string) []string {
	seen := make(map[string]bool)
	var out []string
	for _, t := range tags {
		for _, m := range mitreTagRegex.FindAllString(t, -1) {
			up := strings.ToUpper(m)
			if !seen[up] {
				seen[up] = true
				out = append(out, up)
			}
		}
	}
	return out
}

func discoverFalcoLog(override string) string {
	if override != "" {
		if _, err := os.Stat(override); err == nil {
			return override
		}
		return ""
	}
	if runtime.GOOS != "linux" {
		return ""
	}
	candidates := []string{
		"/var/log/falco/falco.json",
		"/var/log/falco.json",
		"/run/falco/alerts.json",
	}
	for _, c := range candidates {
		if _, err := os.Stat(c); err == nil {
			return c
		}
	}
	return ""
}

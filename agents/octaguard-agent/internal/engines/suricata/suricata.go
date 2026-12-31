package suricata

import (
	"context"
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

var mitreIDRegex = regexp.MustCompile(`(?i)\bT\d{4}(?:\.\d{3})?\b`)

// Config configures the Suricata EVE JSON NIDS sidecar tailer.
type Config struct {
	Hostname       string
	EvePath        string        // Optional explicit path to Suricata eve.json
	CheckpointPath string        // Optional byte-offset checkpoint file
	PollInterval   time.Duration // Tail poll interval (defaults to 2s)
	IncludeAnomaly bool          // Also emit Suricata event_type=anomaly records
	SeekEOFOnStart bool          // Skip stale historical lines on initial startup
}

type eveEvent struct {
	Timestamp string     `json:"timestamp"`
	EventType string     `json:"event_type"`
	FlowID    uint64     `json:"flow_id"`
	SrcIP     string     `json:"src_ip"`
	SrcPort   int        `json:"src_port"`
	DestIP    string     `json:"dest_ip"`
	DestPort  int        `json:"dest_port"`
	Proto     string     `json:"proto"`
	AppProto  string     `json:"app_proto"`
	Alert     *eveAlert  `json:"alert"`
	Anomaly   *eveAnom   `json:"anomaly"`
}

type eveAlert struct {
	Action      string              `json:"action"`
	GID         int                 `json:"gid"`
	SignatureID int                 `json:"signature_id"`
	Rev         int                 `json:"rev"`
	Signature   string              `json:"signature"`
	Category    string              `json:"category"`
	Severity    int                 `json:"severity"` // 1=critical, 2=high, 3=medium, 4=low
	Metadata    map[string][]string `json:"metadata"`
}

type eveAnom struct {
	Type  string `json:"type"`
	Event string `json:"event"`
	Layer string `json:"layer"`
}

// Engine tails Suricata's eve.json log and converts NIDS alerts into unified OctaGuard alerts.
type Engine struct {
	cfg     Config
	evePath string

	mu      sync.RWMutex
	state   engines.EngineState
	detail  string
	lastErr string
	updated time.Time
}

// New creates a Suricata EVE JSON tailer with OS-aware auto-discovery.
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
		evePath: discoverEvePath(cfg.EvePath),
		state:   engines.StateStarting,
		updated: time.Now().UTC(),
	}
}

func (e *Engine) Name() engines.EngineName {
	return engines.EngineSuricata
}

func (e *Engine) Status() engines.EngineStatus {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return engines.EngineStatus{
		Name:      engines.EngineSuricata,
		State:     e.state,
		Detail:    e.detail,
		LastError: e.lastErr,
		UpdatedAt: e.updated.Format(time.RFC3339),
	}
}

// ParseLine parses a single Suricata eve.json line. Returns (alert, true) when
// the line represents an actionable NIDS alert (or anomaly when configured).
func (e *Engine) ParseLine(line string) (engines.Alert, bool) {
	var ev eveEvent
	if err := json.Unmarshal([]byte(line), &ev); err != nil {
		return engines.Alert{}, false
	}

	if ev.EventType == "alert" && ev.Alert != nil {
		sig := strings.TrimSpace(ev.Alert.Signature)
		if sig == "" {
			sig = "Suricata Network Intrusion Alert"
		}
		ruleID := fmt.Sprintf("SUR-%d", ev.Alert.SignatureID)
		if ev.Alert.SignatureID <= 0 {
			ruleID = "SUR-ALERT"
		}

		evidence := map[string]any{
			"srcIp":       ev.SrcIP,
			"srcPort":     ev.SrcPort,
			"dstIp":       ev.DestIP,
			"dstPort":     ev.DestPort,
			"proto":       ev.Proto,
			"category":    ev.Alert.Category,
			"action":      ev.Alert.Action,
			"signatureId": ev.Alert.SignatureID,
			"port":        ev.DestPort,
		}
		if ev.AppProto != "" {
			evidence["appProto"] = ev.AppProto
		}
		if ev.FlowID > 0 {
			evidence["flowId"] = ev.FlowID
		}

		return engines.NewAlert(
			engines.EngineSuricata,
			ruleID,
			sig,
			ev.Alert.Category,
			mapPriority(ev.Alert.Severity),
			e.cfg.Hostname,
			extractMITRE(ev.Alert),
			evidence,
		), true
	}

	if e.cfg.IncludeAnomaly && ev.EventType == "anomaly" && ev.Anomaly != nil {
		title := fmt.Sprintf("Network Protocol Anomaly (%s)", ev.Anomaly.Event)
		return engines.NewAlert(
			engines.EngineSuricata,
			"SUR-ANOMALY",
			title,
			ev.Anomaly.Type,
			engines.SeverityLow,
			e.cfg.Hostname,
			nil,
			map[string]any{
				"srcIp":   ev.SrcIP,
				"dstIp":   ev.DestIP,
				"dstPort": ev.DestPort,
				"proto":   ev.Proto,
				"layer":   ev.Anomaly.Layer,
				"event":   ev.Anomaly.Event,
			},
		), true
	}

	return engines.Alert{}, false
}

// Start continuously tails Suricata's eve.json. Returns engines.ErrUnavailable
// cleanly when Suricata eve.json does not exist on the host.
func (e *Engine) Start(ctx context.Context, emit engines.EventSink) error {
	if e.evePath == "" {
		msg := "Suricata eve.json not found on host (install Suricata or set --suricata-eve)"
		e.setState(engines.StateUnavailable, msg, msg)
		return fmt.Errorf("%w: %s", engines.ErrUnavailable, msg)
	}

	detail := fmt.Sprintf("tailing %s", filepath.Base(e.evePath))
	e.setState(engines.StateRunning, detail, "")

	tailer := engines.NewFileTailer(e.evePath, e.cfg.CheckpointPath)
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

func mapPriority(p int) engines.Severity {
	switch p {
	case 1:
		return engines.SeverityCritical
	case 2:
		return engines.SeverityHigh
	case 3:
		return engines.SeverityMedium
	default:
		return engines.SeverityLow
	}
}

func extractMITRE(a *eveAlert) []string {
	seen := make(map[string]bool)
	var out []string
	add := func(id string) {
		up := strings.ToUpper(strings.TrimSpace(id))
		if up != "" && !seen[up] {
			seen[up] = true
			out = append(out, up)
		}
	}
	if a.Metadata != nil {
		for k, vals := range a.Metadata {
			if strings.Contains(strings.ToLower(k), "mitre") {
				for _, v := range vals {
					for _, m := range mitreIDRegex.FindAllString(v, -1) {
						add(m)
					}
				}
			}
		}
	}
	for _, m := range mitreIDRegex.FindAllString(a.Signature, -1) {
		add(m)
	}
	return out
}

func discoverEvePath(override string) string {
	if override != "" {
		if _, err := os.Stat(override); err == nil {
			return override
		}
		return ""
	}
	var candidates []string
	switch runtime.GOOS {
	case "windows":
		candidates = []string{
			`C:\Program Files\Suricata\log\eve.json`,
			`C:\ProgramData\Suricata\log\eve.json`,
		}
	case "darwin":
		candidates = []string{
			"/opt/homebrew/var/log/suricata/eve.json",
			"/usr/local/var/log/suricata/eve.json",
		}
	default:
		candidates = []string{
			"/var/log/suricata/eve.json",
			"/var/log/nsm/suricata/eve.json",
		}
	}
	for _, c := range candidates {
		if _, err := os.Stat(c); err == nil {
			return c
		}
	}
	return ""
}

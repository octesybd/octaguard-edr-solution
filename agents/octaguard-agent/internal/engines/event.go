package engines

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"time"
)

// EngineName identifies a pluggable detection or telemetry engine.
type EngineName string

const (
	EngineSigma        EngineName = "sigma"
	EngineOsquery      EngineName = "osquery"
	EngineYaraX        EngineName = "yarax"
	EngineVelociraptor EngineName = "vql"
	EngineClamAV       EngineName = "clamav"
	EngineSuricata     EngineName = "suricata"
	EngineFalco        EngineName = "falco"
)

// Severity mirrors the OctaGuard control-plane severity scale.
type Severity string

const (
	SeverityInfo     Severity = "info"
	SeverityLow      Severity = "low"
	SeverityMedium   Severity = "medium"
	SeverityHigh     Severity = "high"
	SeverityCritical Severity = "critical"
)

// EngineState represents the live lifecycle status of an engine worker.
type EngineState string

const (
	StateStarting    EngineState = "starting"
	StateRunning     EngineState = "running"
	StateDegraded    EngineState = "degraded"
	StateUnavailable EngineState = "unavailable"
	StateStopped     EngineState = "stopped"
)

// Alert is the unified, normalized detection envelope emitted by every engine
// into the worker's offline queue.jsonl and signed HTTP/WS ingest batch.
type Alert struct {
	ID           string         `json:"id"`
	Engine       EngineName     `json:"engine"`
	RuleID       string         `json:"ruleId"`
	RuleTitle    string         `json:"ruleTitle"`
	Description  string         `json:"description,omitempty"`
	MITRE        []string       `json:"mitre,omitempty"`
	Severity     Severity       `json:"severity"`
	Hostname     string         `json:"hostname"`
	TargetModule string         `json:"targetModule"`
	Evidence     map[string]any `json:"evidence,omitempty"`
	Timestamp    string         `json:"timestamp"`
}

// EngineStatus reports runtime health metrics for a registered engine.
type EngineStatus struct {
	Name        EngineName  `json:"name"`
	State       EngineState `json:"state"`
	Detail      string      `json:"detail,omitempty"`
	AlertsEmitted int64     `json:"alertsEmitted"`
	Restarts    int         `json:"restarts"`
	LastError   string      `json:"lastError,omitempty"`
	UpdatedAt   string      `json:"updatedAt"`
}

// EventSink receives normalized alerts produced by engines.
type EventSink func(alert Alert)

// Engine is the common contract implemented by all OctaGuard detection engines.
type Engine interface {
	Name() EngineName
	Start(ctx context.Context, emit EventSink) error
	Status() EngineStatus
}

// NewAlert builds a normalized Alert with deterministic ID, UTC RFC3339 timestamp,
// and automatic target-module routing.
func NewAlert(
	engine EngineName,
	ruleID, title, description string,
	severity Severity,
	hostname string,
	mitre []string,
	evidence map[string]any,
) Alert {
	now := time.Now().UTC().Format(time.RFC3339)
	h := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%s|%s|%d", engine, ruleID, hostname, now, time.Now().UnixNano())))
	id := fmt.Sprintf("eng_%s", hex.EncodeToString(h[:6]))

	if severity == "" {
		severity = SeverityMedium
	}

	return Alert{
		ID:           id,
		Engine:       engine,
		RuleID:       ruleID,
		RuleTitle:    title,
		Description:  description,
		MITRE:        mitre,
		Severity:     severity,
		Hostname:     hostname,
		TargetModule: RouteTargetModule(engine),
		Evidence:     evidence,
		Timestamp:    now,
	}
}

// RouteTargetModule maps each engine to its primary OctaGuard SOC module.
func RouteTargetModule(engine EngineName) string {
	switch engine {
	case EngineSigma, EngineFalco:
		return "mitre"
	case EngineOsquery:
		return "endpoints"
	case EngineYaraX, EngineClamAV:
		return "malware"
	case EngineSuricata:
		return "network"
	case EngineVelociraptor:
		return "fim"
	default:
		return "overview"
	}
}

// DedupKey returns a stable fingerprint used by Manager to suppress alert storms.
func (a Alert) DedupKey() string {
	entity := ""
	if a.Evidence != nil {
		for _, k := range []string{"pid", "path", "port", "name", "username", "commandLine", "key"} {
			if v, ok := a.Evidence[k]; ok && v != nil {
				entity += fmt.Sprintf("|%s=%v", k, v)
			}
		}
	}
	return fmt.Sprintf("%s|%s|%s%s", a.Engine, a.RuleID, a.Hostname, entity)
}

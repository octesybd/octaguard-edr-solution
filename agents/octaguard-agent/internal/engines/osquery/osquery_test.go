package osquery

import (
	"context"
	"sync/atomic"
	"testing"

	"github.com/octesy/octaguard-agent/internal/engines"
)

func TestOsqueryBaselineThenDriftDetection(t *testing.T) {
	var cycle atomic.Int32
	eng := NewWithRunner(Config{Hostname: "SRV-DB-01"}, func(ctx context.Context, sql string) ([]map[string]string, error) {
		if cycle.Load() == 0 {
			return []map[string]string{
				{"pid": "100", "port": "22", "protocol": "6", "address": "0.0.0.0"},
			}, nil
		}
		return []map[string]string{
			{"pid": "100", "port": "22", "protocol": "6", "address": "0.0.0.0"},
			{"pid": "912", "port": "4444", "protocol": "6", "address": "0.0.0.0"},
		}, nil
	})

	packs := []QueryPack{
		{
			Name:      "listening_ports",
			RuleID:    "OSQ-PORT-DRIFT",
			Title:     "New Listening Network Port Detected",
			Severity:  engines.SeverityMedium,
			MITRE:     []string{"T1049"},
			SQL:       "SELECT pid, port, protocol, address FROM listening_ports;",
			KeyFields: []string{"port", "protocol", "address"},
		},
	}

	var alerts []engines.Alert
	emit := func(a engines.Alert) {
		alerts = append(alerts, a)
	}

	// Cycle 1 establishes baseline — must emit 0 alerts.
	if err := eng.RunCycle(context.Background(), packs, emit); err != nil {
		t.Fatalf("unexpected error on baseline cycle: %v", err)
	}
	if len(alerts) != 0 {
		t.Fatalf("expected 0 alerts during baseline cycle, got %d", len(alerts))
	}

	// Cycle 2 introduces new port 4444 — must emit exactly 1 drift alert.
	cycle.Store(1)
	if err := eng.RunCycle(context.Background(), packs, emit); err != nil {
		t.Fatalf("unexpected error on drift cycle: %v", err)
	}
	if len(alerts) != 1 {
		t.Fatalf("expected 1 drift alert, got %d", len(alerts))
	}
	if alerts[0].RuleID != "OSQ-PORT-DRIFT" || alerts[0].Evidence["port"] != "4444" {
		t.Fatalf("unexpected drift alert payload: %+v", alerts[0])
	}
}

package suricata

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/octesy/octaguard-agent/internal/engines"
)

func TestSuricataParseAlertAndIgnoreFlow(t *testing.T) {
	eng := New(Config{Hostname: "EDGE-GW-01"})

	flowLine := `{"event_type":"flow","src_ip":"10.0.0.5","dest_ip":"1.1.1.1","proto":"UDP"}`
	if _, ok := eng.ParseLine(flowLine); ok {
		t.Fatalf("expected non-alert flow event to be ignored")
	}

	alertLine := `{"timestamp":"2026-12-31T09:40:00Z","event_type":"alert","flow_id":99123,"src_ip":"198.51.100.22","src_port":51234,"dest_ip":"10.0.1.15","dest_port":445,"proto":"TCP","app_proto":"smb","alert":{"action":"allowed","gid":1,"signature_id":2027865,"rev":2,"signature":"ET EXPLOIT Possible EternalBlue SMB T1210","category":"Attempted Administrator Privilege Gain","severity":1,"metadata":{"mitre_technique_id":["T1210"]}}}`
	alert, ok := eng.ParseLine(alertLine)
	if !ok {
		t.Fatalf("expected Suricata alert line to parse")
	}
	if alert.RuleID != "SUR-2027865" {
		t.Fatalf("unexpected rule ID: %s", alert.RuleID)
	}
	if alert.Severity != engines.SeverityCritical {
		t.Fatalf("expected critical severity for priority 1, got %s", alert.Severity)
	}
	if alert.TargetModule != "network" {
		t.Fatalf("expected network routing, got %s", alert.TargetModule)
	}
	if len(alert.MITRE) != 1 || alert.MITRE[0] != "T1210" {
		t.Fatalf("expected MITRE T1210, got %+v", alert.MITRE)
	}
}

func TestSuricataTailEveAndRotation(t *testing.T) {
	dir := t.TempDir()
	eve := filepath.Join(dir, "eve.json")
	ckpt := filepath.Join(dir, "eve.offset")
	if err := os.WriteFile(eve, nil, 0o600); err != nil {
		t.Fatal(err)
	}

	eng := New(Config{
		Hostname:       "IDS-NODE-01",
		EvePath:        eve,
		CheckpointPath: ckpt,
		PollInterval:   40 * time.Millisecond,
		SeekEOFOnStart: true,
	})

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	got := make(chan engines.Alert, 2)
	go func() {
		_ = eng.Start(ctx, func(a engines.Alert) { got <- a })
	}()

	time.Sleep(60 * time.Millisecond)
	f, err := os.OpenFile(eve, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString(`{"event_type":"alert","src_ip":"203.0.113.8","dest_ip":"10.0.0.9","dest_port":22,"proto":"TCP","alert":{"signature_id":2001219,"signature":"ET SCAN Potential SSH Scan","category":"Attempted Information Leak","severity":2}}` + "\n")
	_ = f.Close()

	select {
	case a := <-got:
		if a.RuleID != "SUR-2001219" || a.Severity != engines.SeverityHigh {
			t.Fatalf("unexpected tailed alert: %+v", a)
		}
	case <-ctx.Done():
		t.Fatalf("timed out waiting for tailed Suricata alert")
	}
}

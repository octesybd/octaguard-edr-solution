package yarax

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/octesy/octaguard-agent/internal/engines"
)

type mockScanner struct {
	hits map[string][]Match
}

func (m *mockScanner) ScanFile(_ context.Context, path string) ([]Match, error) {
	return m.hits[filepath.Base(path)], nil
}

func (m *mockScanner) RuleCount() int { return 4 }
func (m *mockScanner) Close() error   { return nil }

func TestYaraXScanEmitsNormalizedAlert(t *testing.T) {
	dir := t.TempDir()
	sample := filepath.Join(dir, "dropper.bin")
	if err := os.WriteFile(sample, []byte("MZ-test-payload"), 0o600); err != nil {
		t.Fatalf("write sample: %v", err)
	}

	eng := New(Config{
		Hostname: "win-soc-01",
		ScanDirs: []string{dir},
		Scanner: &mockScanner{
			hits: map[string][]Match{
				"dropper.bin": {
					{
						RuleID:      "MAL_Win_Dropper_01",
						Namespace:   "malware",
						Description: "Generic PE Dropper Pattern",
						Severity:    engines.SeverityCritical,
						MITRE:       []string{"T1027", "T1105"},
						Tags:        []string{"pe", "packed"},
					},
				},
			},
		},
	})

	var got []engines.Alert
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	scanned, err := eng.ScanPath(ctx, dir, func(a engines.Alert) {
		got = append(got, a)
	})
	if err != nil {
		t.Fatalf("ScanPath error: %v", err)
	}
	if scanned != 1 {
		t.Fatalf("expected 1 scanned file, got %d", scanned)
	}
	if len(got) != 1 {
		t.Fatalf("expected 1 alert, got %d", len(got))
	}
	alert := got[0]
	if alert.Engine != engines.EngineYaraX {
		t.Fatalf("expected engine yarax, got %s", alert.Engine)
	}
	if alert.TargetModule != "malware" {
		t.Fatalf("expected targetModule malware, got %s", alert.TargetModule)
	}
	if alert.Severity != engines.SeverityCritical {
		t.Fatalf("expected critical severity, got %s", alert.Severity)
	}
	if alert.Evidence["sha256"] == "" || alert.Evidence["sha256"] == nil {
		t.Fatalf("expected sha256 digest in alert evidence")
	}
}

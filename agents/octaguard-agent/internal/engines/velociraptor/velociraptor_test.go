package velociraptor

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/octesy/octaguard-agent/internal/engines"
)

func TestRunArtifactRejectsDisallowedID(t *testing.T) {
	eng := New(Config{
		Hostname:   "win-forensics-01",
		BinaryPath: "/usr/local/bin/velociraptor",
		Runner: func(_ context.Context, _ string, _ ...string) ([]byte, error) {
			t.Fatal("runner must never be called for non-allowlisted artifacts")
			return nil, nil
		},
	})

	_, err := eng.RunArtifact(context.Background(), "Custom.Arbitrary.ShellExec; rm -rf /", nil)
	if err == nil || !strings.Contains(err.Error(), "allowlist") {
		t.Fatalf("expected allowlist rejection error, got: %v", err)
	}
}

func TestRunArtifactParsesJSONLAndRoutesToFIM(t *testing.T) {
	var seenArgs []string
	eng := New(Config{
		Hostname:   "lin-prod-07",
		BinaryPath: "/usr/local/bin/velociraptor",
		Runner: func(_ context.Context, _ string, args ...string) ([]byte, error) {
			seenArgs = append([]string(nil), args...)
			return []byte(
				`{"user":"root","command":"/usr/local/bin/backup.sh","schedule":"0 2 * * *"}` + "\n" +
					`{"user":"svc","command":"/tmp/miner","schedule":"*/5 * * * *"}` + "\n",
			), nil
		},
	})

	var alerts []engines.Alert
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	count, err := eng.RunArtifact(ctx, "Linux.Sys.Crontab", func(a engines.Alert) {
		alerts = append(alerts, a)
	})
	if err != nil {
		t.Fatalf("RunArtifact error: %v", err)
	}
	if count != 2 {
		t.Fatalf("expected 2 forensic rows, got %d", count)
	}
	if len(seenArgs) < 3 || seenArgs[2] != "Linux.Sys.Crontab" {
		t.Fatalf("unexpected runner args: %v", seenArgs)
	}
	if len(alerts) != 1 {
		t.Fatalf("expected 1 alert, got %d", len(alerts))
	}
	a := alerts[0]
	if a.Engine != engines.EngineVelociraptor || a.TargetModule != "fim" {
		t.Fatalf("unexpected engine/module routing: %+v", a)
	}
	if a.RuleID != "VQL-Linux.Sys.Crontab" {
		t.Fatalf("unexpected ruleId: %s", a.RuleID)
	}
}

package falco

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/octesy/octaguard-agent/internal/engines"
)

func TestFalcoParseJSONAlert(t *testing.T) {
	eng := New(Config{Hostname: "K8S-NODE-03"})
	line := `{"output":"Shell spawned in container (user=root container=web-api cmdline=/bin/sh -i)","priority":"CRITICAL","rule":"Terminal shell in container","time":"2026-12-31T09:42:00.000Z","source":"syscall","tags":["container","shell","mitre_execution","T1059"],"output_fields":{"proc.pid":4812,"proc.name":"sh","proc.cmdline":"/bin/sh -i","user.name":"root","container.name":"web-api","container.image.repo":"nginx","evt.type":"execve"}}`

	alert, ok := eng.ParseLine(line)
	if !ok {
		t.Fatalf("expected Falco JSON line to parse")
	}
	if alert.Severity != engines.SeverityCritical {
		t.Fatalf("expected critical severity, got %s", alert.Severity)
	}
	if alert.TargetModule != "mitre" {
		t.Fatalf("expected mitre routing, got %s", alert.TargetModule)
	}
	if len(alert.MITRE) != 1 || alert.MITRE[0] != "T1059" {
		t.Fatalf("expected MITRE T1059, got %+v", alert.MITRE)
	}
	if alert.Evidence["container"] != "web-api" {
		t.Fatalf("expected container evidence web-api, got %+v", alert.Evidence)
	}
}

func TestFalcoTailWithExplicitLogPath(t *testing.T) {
	dir := t.TempDir()
	logFile := filepath.Join(dir, "falco.json")
	if err := os.WriteFile(logFile, nil, 0o600); err != nil {
		t.Fatal(err)
	}

	eng := New(Config{
		Hostname:       "LIN-PROD-01",
		LogPath:        logFile,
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
	f, err := os.OpenFile(logFile, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString(`{"rule":"Read sensitive file untrusted","priority":"ERROR","output":"cat /etc/shadow","source":"syscall","tags":["filesystem","T1003.008"],"output_fields":{"proc.pid":701,"fd.name":"/etc/shadow","user.name":"nobody"}}` + "\n")
	_ = f.Close()

	select {
	case a := <-got:
		if a.Severity != engines.SeverityHigh || a.Evidence["path"] != "/etc/shadow" {
			t.Fatalf("unexpected tailed Falco alert: %+v", a)
		}
	case <-ctx.Done():
		t.Fatalf("timed out waiting for tailed Falco alert")
	}
}

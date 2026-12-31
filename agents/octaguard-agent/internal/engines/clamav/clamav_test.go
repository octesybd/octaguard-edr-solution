package clamav

import (
	"bufio"
	"context"
	"encoding/binary"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/octesy/octaguard-agent/internal/engines"
)

func startMockClamd(t *testing.T) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock clamd: %v", err)
	}

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go handleMockClamdConn(conn)
		}
	}()

	return ln.Addr().String(), func() { _ = ln.Close() }
}

func handleMockClamdConn(conn net.Conn) {
	defer conn.Close()
	r := bufio.NewReader(conn)
	cmd, err := r.ReadString('\x00')
	if err != nil {
		return
	}
	switch strings.TrimRight(cmd, "\x00") {
	case "zPING":
		_, _ = conn.Write([]byte("PONG\x00"))
	case "zVERSION":
		_, _ = conn.Write([]byte("ClamAV 1.4.0/27400\x00"))
	case "zINSTREAM":
		var buf strings.Builder
		hdr := make([]byte, 4)
		for {
			if _, err := io.ReadFull(r, hdr); err != nil {
				return
			}
			size := binary.BigEndian.Uint32(hdr)
			if size == 0 {
				break
			}
			chunk := make([]byte, size)
			if _, err := io.ReadFull(r, chunk); err != nil {
				return
			}
			buf.Write(chunk)
		}
		if strings.Contains(buf.String(), "EICAR-TEST") {
			_, _ = conn.Write([]byte("stream: Eicar-Test-Signature FOUND\x00"))
		} else {
			_, _ = conn.Write([]byte("stream: OK\x00"))
		}
	}
}

func TestClamdProtocolAndScan(t *testing.T) {
	addr, closeFn := startMockClamd(t)
	defer closeFn()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	cl := NewClient(addr, 2*time.Second)
	if err := cl.Ping(ctx); err != nil {
		t.Fatalf("Ping failed: %v", err)
	}
	ver, err := cl.Version(ctx)
	if err != nil || !strings.Contains(ver, "ClamAV") {
		t.Fatalf("unexpected Version reply: %q err=%v", ver, err)
	}

	dir := t.TempDir()
	cleanFile := filepath.Join(dir, "clean.txt")
	eicarFile := filepath.Join(dir, "eicar.txt")
	if err := os.WriteFile(cleanFile, []byte("hello world"), 0o600); err != nil {
		t.Fatalf("write clean file: %v", err)
	}
	if err := os.WriteFile(eicarFile, []byte("X5O-EICAR-TEST-SAMPLE"), 0o600); err != nil {
		t.Fatalf("write eicar file: %v", err)
	}

	eng := New(Config{
		Hostname: "lin-web-02",
		Addr:     addr,
		ScanDirs: []string{dir},
	})

	var alerts []engines.Alert
	scanned, err := eng.ScanPath(ctx, dir, func(a engines.Alert) {
		alerts = append(alerts, a)
	})
	if err != nil {
		t.Fatalf("ScanPath error: %v", err)
	}
	if scanned != 2 {
		t.Fatalf("expected 2 scanned files, got %d", scanned)
	}
	if len(alerts) != 1 {
		t.Fatalf("expected 1 malware alert, got %d", len(alerts))
	}
	if alerts[0].Engine != engines.EngineClamAV || alerts[0].TargetModule != "malware" {
		t.Fatalf("unexpected alert metadata: %+v", alerts[0])
	}
	if alerts[0].Severity != engines.SeverityCritical {
		t.Fatalf("expected critical severity, got %s", alerts[0].Severity)
	}
}

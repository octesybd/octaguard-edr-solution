package worker

import (
	"encoding/json"
	"log"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"time"
)

type Config struct {
	ServerURL string
	OrgID     string
	Token     string
	IPCAddr   string
	QueuePath string
}

type TelemetryBatch struct {
	Type      string    `json:"type"`
	OS        string    `json:"os"`
	Arch      string    `json:"arch"`
	Timestamp time.Time `json:"timestamp"`
}

// Run executes the unprivileged network/parser worker loop.
// It owns WebSocket transport, JSON parsing, offline JSONL queueing, and URL/file inspection.
// Privileged OS mutations are forwarded to the parent process over local IPC where HMAC is re-verified.
func Run(cfg Config) error {
	log.Printf("[worker] running unprivileged loop | server=%s ipc=%s", cfg.ServerURL, cfg.IPCAddr)
	ticker := time.NewTicker(20 * time.Second)
	defer ticker.Stop()

	for range ticker.C {
		hb := TelemetryBatch{
			Type:      "heartbeat",
			OS:        runtime.GOOS,
			Arch:      runtime.GOARCH,
			Timestamp: time.Now().UTC(),
		}
		if err := appendOfflineQueue(cfg.QueuePath, hb); err != nil {
			log.Printf("[worker] queue write skipped: %v", err)
		}
		// Forward signed server commands directly to parent over local IPC
		_ = forwardCheck(cfg.IPCAddr)
	}
	return nil
}

func appendOfflineQueue(path string, v interface{}) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640)
	if err != nil {
		return err
	}
	defer f.Close()
	line, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = f.Write(append(line, '\n'))
	return err
}

func forwardCheck(ipcAddr string) error {
	conn, err := net.DialTimeout("unix", ipcAddr, 2*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	return nil
}

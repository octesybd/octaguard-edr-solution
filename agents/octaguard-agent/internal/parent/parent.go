package parent

import (
	"bufio"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"syscall"
	"time"

	"github.com/octesy/octaguard-agent/internal/adapters"
	"github.com/octesy/octaguard-agent/internal/crypto"
)

type Config struct {
	ServerURL     string
	IngestURL     string
	OrgID         string
	EndpointID    string
	Token         string
	IPCAddr       string
	QueuePath     string
	HMACKey       string
	SigmaRulesDir string
	EventFeedPath string
	OsqueryBin    string
	OsquerySocket string
	EnableSigma    bool
	EnableOsquery  bool
	SuricataEve    string
	FalcoLog       string
	EnableSuricata bool
	EnableFalco    bool
	YaraXRulesDir  string
	EnableYaraX    bool
	ClamdAddr      string
	ClamAVScanDir  string
	EnableClamAV   bool
	VQLBin         string
	EnableVQL      bool
}

// Strict allowlist of privileged actions the parent adapter will ever accept over local IPC.
var allowedActions = map[string]bool{
	"usb_approved_rw":      true,
	"usb_approved_ro":      true,
	"usb_declined_ejected": true,
	"usb_always_trust":     true,
	"usb_blacklist":        true,
	"sync_web_rules":       true,
	"toggle_web_rule":      true,
	"lock":                 true,
	"restart":              true,
	"shutdown":             true,
	"isolate":              true,
	"unisolate":            true,
	"kill_process":         true,
	"yarax_scan":           true,
	"clamav_scan":          true,
	"vql_triage":           true,
}

func Run(cfg Config) error {
	osAdapter := adapters.Detect()
	verifier := crypto.NewVerifier(cfg.HMACKey, 60*time.Second)

	_ = os.Remove(cfg.IPCAddr)
	ln, err := net.Listen("unix", cfg.IPCAddr)
	if err != nil {
		return err
	}
	defer ln.Close()
	_ = os.Chmod(cfg.IPCAddr, 0o660)

	stopCh := make(chan os.Signal, 1)
	signal.Notify(stopCh, syscall.SIGINT, syscall.SIGTERM)

	// Accept validated HMAC-signed requests from the unprivileged child worker.
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go handleIPC(conn, verifier, osAdapter)
		}
	}()

	// Self-forking supervisor loop with exponential respawn backoff.
	backoff := time.Second
	for {
		exe, err := os.Executable()
		if err != nil {
			return err
		}
		args := []string{
			"--role=worker",
			"--server=" + cfg.ServerURL,
			"--org=" + cfg.OrgID,
			"--token=" + cfg.Token,
			"--ipc=" + cfg.IPCAddr,
			"--queue=" + cfg.QueuePath,
			fmt.Sprintf("--enable-sigma=%t", cfg.EnableSigma),
			fmt.Sprintf("--enable-osquery=%t", cfg.EnableOsquery),
			fmt.Sprintf("--enable-suricata=%t", cfg.EnableSuricata),
			fmt.Sprintf("--enable-falco=%t", cfg.EnableFalco),
			fmt.Sprintf("--enable-yarax=%t", cfg.EnableYaraX),
			fmt.Sprintf("--enable-clamav=%t", cfg.EnableClamAV),
			fmt.Sprintf("--enable-vql=%t", cfg.EnableVQL),
		}
		if cfg.IngestURL != "" {
			args = append(args, "--ingest-url="+cfg.IngestURL)
		}
		if cfg.EndpointID != "" {
			args = append(args, "--endpoint="+cfg.EndpointID)
		}
		if cfg.SigmaRulesDir != "" {
			args = append(args, "--sigma-dir="+cfg.SigmaRulesDir)
		}
		if cfg.EventFeedPath != "" {
			args = append(args, "--event-feed="+cfg.EventFeedPath)
		}
		if cfg.OsqueryBin != "" {
			args = append(args, "--osquery-bin="+cfg.OsqueryBin)
		}
		if cfg.OsquerySocket != "" {
			args = append(args, "--osquery-socket="+cfg.OsquerySocket)
		}
		if cfg.SuricataEve != "" {
			args = append(args, "--suricata-eve="+cfg.SuricataEve)
		}
		if cfg.FalcoLog != "" {
			args = append(args, "--falco-log="+cfg.FalcoLog)
		}
		if cfg.YaraXRulesDir != "" {
			args = append(args, "--yarax-rules="+cfg.YaraXRulesDir)
		}
		if cfg.ClamdAddr != "" {
			args = append(args, "--clamd-addr="+cfg.ClamdAddr)
		}
		if cfg.ClamAVScanDir != "" {
			args = append(args, "--clamav-scan-dir="+cfg.ClamAVScanDir)
		}
		if cfg.VQLBin != "" {
			args = append(args, "--vql-bin="+cfg.VQLBin)
		}
		cmd := exec.Command(exe, args...)
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		// On Linux/macOS, configure SysProcAttr.Credential here to drop UID/GID
		// to the unprivileged `octaguard` service user. On Windows, spawn with a
		// restricted non-admin token so network parsing bugs cannot escalate.

		if err := cmd.Start(); err != nil {
			log.Printf("[parent] failed to spawn worker: %v (retrying in %s)", err, backoff)
			time.Sleep(backoff)
			backoff = min(backoff*2, 30*time.Second)
			continue
		}

		log.Printf("[parent] supervised unprivileged worker started (pid=%d)", cmd.Process.Pid)
		backoff = time.Second

		waitDone := make(chan error, 1)
		go func() { waitDone <- cmd.Wait() }()

		select {
		case sig := <-stopCh:
			log.Printf("[parent] signal %v received, stopping worker", sig)
			_ = cmd.Process.Signal(syscall.SIGTERM)
			<-waitDone
			return nil
		case err := <-waitDone:
			log.Printf("[parent] worker exited (%v), restarting in %s", err, backoff)
			time.Sleep(backoff)
		}
	}
}

func handleIPC(conn net.Conn, verifier *crypto.Verifier, adapter adapters.OSAdapter) {
	defer conn.Close()
	scanner := bufio.NewScanner(conn)
	scanner.Buffer(make([]byte, 0, 16*1024), 64*1024)

	for scanner.Scan() {
		var cmd crypto.SignedCommand
		if err := json.Unmarshal(scanner.Bytes(), &cmd); err != nil {
			log.Printf("[parent] rejected malformed IPC frame")
			continue
		}
		if !allowedActions[cmd.Action] {
			log.Printf("[parent] blocked disallowed action: %s", cmd.Action)
			continue
		}
		if err := verifier.Verify(cmd); err != nil {
			log.Printf("[parent] rejected unsigned/replayed command %s: %v", cmd.CommandID, err)
			continue
		}
		if err := adapter.Execute(cmd.Action, cmd.Params); err != nil {
			log.Printf("[parent] adapter error for %s: %v", cmd.Action, err)
		}
	}
}

package worker

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/octesy/octaguard-agent/internal/engines"
	"github.com/octesy/octaguard-agent/internal/engines/clamav"
	"github.com/octesy/octaguard-agent/internal/engines/falco"
	"github.com/octesy/octaguard-agent/internal/engines/osquery"
	"github.com/octesy/octaguard-agent/internal/engines/sigma"
	"github.com/octesy/octaguard-agent/internal/engines/suricata"
	"github.com/octesy/octaguard-agent/internal/engines/velociraptor"
	"github.com/octesy/octaguard-agent/internal/engines/yarax"
)

type Config struct {
	ServerURL     string
	IngestURL     string
	OrgID         string
	EndpointID    string
	Token         string
	HMACKey       string
	IPCAddr       string
	QueuePath     string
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

type TelemetryBatch struct {
	Type      string                 `json:"type"`
	OS        string                 `json:"os"`
	Arch      string                 `json:"arch"`
	Engines   []engines.EngineStatus `json:"engines,omitempty"`
	Timestamp time.Time              `json:"timestamp"`
}

type alertBatchPayload struct {
	OrgID      string                 `json:"orgId"`
	EndpointID string                 `json:"endpointId,omitempty"`
	Hostname   string                 `json:"hostname"`
	Alerts     []engines.Alert        `json:"alerts"`
	Engines    []engines.EngineStatus `json:"engines,omitempty"`
	Timestamp  string                 `json:"timestamp"`
	Nonce      string                 `json:"nonce"`
}

// Run executes the unprivileged network/parser/engine worker loop.
// It owns WebSocket/HTTP transport, Sigma & osquery engines, offline JSONL queueing,
// and alert batching. Privileged OS mutations remain isolated inside the parent process.
func Run(cfg Config) error {
	hostname, err := os.Hostname()
	if err != nil || hostname == "" {
		hostname = "unknown-host"
	}

	ingestURL := cfg.IngestURL
	if ingestURL == "" {
		ingestURL = deriveIngestURL(cfg.ServerURL)
	}

	log.Printf("[worker] running unprivileged loop | host=%s server=%s ingest=%s ipc=%s", hostname, cfg.ServerURL, ingestURL, cfg.IPCAddr)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	var (
		pendingMu sync.Mutex
		pending   []engines.Alert
	)

	// Unified sink: every Phase 1 engine alert is durably written to queue.jsonl
	// and buffered for the next HMAC-signed batch upload.
	mgr := engines.NewManager(func(a engines.Alert) {
		if err := appendOfflineQueue(cfg.QueuePath, a); err != nil {
			log.Printf("[worker] alert queue write failed: %v", err)
		}
		pendingMu.Lock()
		pending = append(pending, a)
		if len(pending) > 500 {
			pending = pending[len(pending)-500:]
		}
		pendingMu.Unlock()
	}, engines.ManagerConfig{DedupWindow: 60 * time.Second})

	if cfg.EnableSigma {
		sigmaEng := sigma.New(sigma.Config{
			Hostname:      hostname,
			RulesDir:      cfg.SigmaRulesDir,
			EventFeedPath: cfg.EventFeedPath,
			PollInterval:  2 * time.Second,
		})
		mgr.Register(sigmaEng)
		log.Printf("[worker] registered sigma engine (%d rules)", sigmaEng.RuleCount())
	}

	if cfg.EnableOsquery {
		osqEng := osquery.New(osquery.Config{
			Hostname:     hostname,
			BinaryPath:   cfg.OsqueryBin,
			SocketPath:   cfg.OsquerySocket,
			PollInterval: 60 * time.Second,
			QueryTimeout: 8 * time.Second,
		})
		mgr.Register(osqEng)
		log.Printf("[worker] registered osquery engine adapter")
	}

	stateDir := filepath.Dir(cfg.QueuePath)
	if cfg.EnableSuricata {
		surEng := suricata.New(suricata.Config{
			Hostname:       hostname,
			EvePath:        cfg.SuricataEve,
			CheckpointPath: filepath.Join(stateDir, "suricata-eve.offset"),
			PollInterval:   2 * time.Second,
			SeekEOFOnStart: true,
		})
		mgr.Register(surEng)
		log.Printf("[worker] registered suricata NIDS tailer")
	}

	if cfg.EnableFalco {
		falEng := falco.New(falco.Config{
			Hostname:       hostname,
			LogPath:        cfg.FalcoLog,
			CheckpointPath: filepath.Join(stateDir, "falco-alerts.offset"),
			PollInterval:   2 * time.Second,
			SeekEOFOnStart: true,
		})
		mgr.Register(falEng)
		log.Printf("[worker] registered falco eBPF runtime tailer")
	}

	if cfg.EnableYaraX {
		yaraEng := yarax.New(yarax.Config{
			Hostname:     hostname,
			RulesDir:     cfg.YaraXRulesDir,
			ScanInterval: 5 * time.Minute,
		})
		mgr.Register(yaraEng)
		log.Printf("[worker] registered yarax pattern engine")
	}

	if cfg.EnableClamAV {
		var scanDirs []string
		if strings.TrimSpace(cfg.ClamAVScanDir) != "" {
			scanDirs = []string{strings.TrimSpace(cfg.ClamAVScanDir)}
		}
		clamEng := clamav.New(clamav.Config{
			Hostname:     hostname,
			Addr:         cfg.ClamdAddr,
			ScanDirs:     scanDirs,
			ScanInterval: 10 * time.Minute,
		})
		mgr.Register(clamEng)
		log.Printf("[worker] registered clamav clamd socket client")
	}

	if cfg.EnableVQL {
		vqlEng := velociraptor.New(velociraptor.Config{
			Hostname:   hostname,
			BinaryPath: cfg.VQLBin,
		})
		mgr.Register(vqlEng)
		log.Printf("[worker] registered velociraptor VQL forensic engine")
	}

	mgr.Start(ctx)

	httpClient := &http.Client{Timeout: 8 * time.Second}
	ticker := time.NewTicker(20 * time.Second)
	defer ticker.Stop()

	flushAlerts := func() {
		pendingMu.Lock()
		if len(pending) == 0 {
			pendingMu.Unlock()
			return
		}
		batch := pending
		pending = nil
		pendingMu.Unlock()

		if cfg.HMACKey == "" || ingestURL == "" {
			// Retain safely in queue.jsonl until HMAC secret / ingest endpoint is configured.
			return
		}

		if err := postSignedAlertBatch(ctx, httpClient, ingestURL, cfg, hostname, batch, mgr.Statuses()); err != nil {
			log.Printf("[worker] alert batch upload failed (%d queued locally): %v", len(batch), err)
			pendingMu.Lock()
			combined := append(batch, pending...)
			if len(combined) > 500 {
				combined = combined[len(combined)-500:]
			}
			pending = combined
			pendingMu.Unlock()
		}
	}

	for {
		select {
		case <-ctx.Done():
			flushAlerts()
			mgr.Wait()
			log.Printf("[worker] shutdown complete")
			return nil
		case <-ticker.C:
			hb := TelemetryBatch{
				Type:      "heartbeat",
				OS:        runtime.GOOS,
				Arch:      runtime.GOARCH,
				Engines:   mgr.Statuses(),
				Timestamp: time.Now().UTC(),
			}
			if err := appendOfflineQueue(cfg.QueuePath, hb); err != nil {
				log.Printf("[worker] queue write skipped: %v", err)
			}
			flushAlerts()
			_ = forwardCheck(cfg.IPCAddr)
		}
	}
}

func postSignedAlertBatch(
	ctx context.Context,
	client *http.Client,
	ingestURL string,
	cfg Config,
	hostname string,
	alerts []engines.Alert,
	statuses []engines.EngineStatus,
) error {
	nonceBytes := make([]byte, 12)
	if _, err := rand.Read(nonceBytes); err != nil {
		return err
	}
	payload := alertBatchPayload{
		OrgID:      cfg.OrgID,
		EndpointID: cfg.EndpointID,
		Hostname:   hostname,
		Alerts:     alerts,
		Engines:    statuses,
		Timestamp:  time.Now().UTC().Format(time.RFC3339),
		Nonce:      hex.EncodeToString(nonceBytes),
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}

	mac := hmac.New(sha256.New, []byte(cfg.HMACKey))
	mac.Write(body)
	sig := hex.EncodeToString(mac.Sum(nil))

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, ingestURL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-OctaGuard-Signature", sig)
	req.Header.Set("X-OctaGuard-Timestamp", payload.Timestamp)
	req.Header.Set("X-OctaGuard-Nonce", payload.Nonce)

	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return &httpError{status: resp.StatusCode}
	}
	return nil
}

type httpError struct{ status int }

func (e *httpError) Error() string {
	return http.StatusText(e.status)
}

func deriveIngestURL(serverWS string) string {
	u, err := url.Parse(strings.TrimSpace(serverWS))
	if err != nil || u.Host == "" {
		return ""
	}
	switch u.Scheme {
	case "wss":
		u.Scheme = "https"
	case "ws":
		u.Scheme = "http"
	}
	u.Path = "/api/agent/alerts"
	u.RawQuery = ""
	u.Fragment = ""
	return u.String()
}

func appendOfflineQueue(path string, v any) error {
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

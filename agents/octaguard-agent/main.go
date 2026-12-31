package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"runtime"

	"github.com/octesy/octaguard-agent/internal/parent"
	"github.com/octesy/octaguard-agent/internal/worker"
)

const agentVersion = "3.2.0-unified"

func main() {
	role := flag.String("role", "parent", "Process role: parent (privileged adapter) or worker (unprivileged network/parser/engines)")
	serverURL := flag.String("server", "wss://console.octaguard.local/ws", "OctaGuard control plane WebSocket URL")
	ingestURL := flag.String("ingest-url", "", "Optional explicit alert ingest URL (defaults to <server>/api/agent/alerts)")
	orgID := flag.String("org", "", "Target organization ID")
	endpointID := flag.String("endpoint", "", "Optional registered endpoint ID")
	token := flag.String("token", "", "One-time enrollment token")
	hmacKey := flag.String("hmac-env", "OCTAGUARD_HMAC_SECRET", "Environment variable holding HMAC-SHA256 signing secret")
	ipcAddr := flag.String("ipc", defaultIPCPath(), "Local Unix domain socket / named pipe for parent-worker IPC")
	queuePath := flag.String("queue", defaultQueuePath(), "Offline JSONL event queue file path")
	sigmaDir := flag.String("sigma-dir", os.Getenv("OCTAGUARD_SIGMA_DIR"), "Optional directory containing custom Sigma YAML rules")
	eventFeed := flag.String("event-feed", os.Getenv("OCTAGUARD_EVENT_FEED"), "Optional JSONL OS/app event feed path for Sigma tailing")
	osqueryBin := flag.String("osquery-bin", os.Getenv("OCTAGUARD_OSQUERY_BIN"), "Optional explicit path to osqueryi binary")
	osquerySock := flag.String("osquery-socket", os.Getenv("OCTAGUARD_OSQUERY_SOCKET"), "Optional path to osquery.em extension socket")
	enableSigma := flag.Bool("enable-sigma", true, "Enable embedded pure-Go Sigma detection engine")
	enableOsquery := flag.Bool("enable-osquery", true, "Enable managed osquery SQL drift engine")
	suricataEve := flag.String("suricata-eve", os.Getenv("OCTAGUARD_SURICATA_EVE"), "Optional path to Suricata eve.json NIDS log")
	falcoLog := flag.String("falco-log", os.Getenv("OCTAGUARD_FALCO_LOG"), "Optional path to Falco JSON eBPF alert log (Linux)")
	enableSuricata := flag.Bool("enable-suricata", true, "Enable Suricata eve.json NIDS sidecar tailer")
	enableFalco := flag.Bool("enable-falco", true, "Enable Linux Falco eBPF alert tailer")
	yaraxRules := flag.String("yarax-rules", os.Getenv("OCTAGUARD_YARAX_RULES"), "Optional directory containing YARA-X .yar/.yara rules")
	enableYaraX := flag.Bool("enable-yarax", true, "Enable YARA-X native pattern-matching engine (requires -tags yarax)")
	clamdAddr := flag.String("clamd-addr", os.Getenv("OCTAGUARD_CLAMD_ADDR"), "Optional ClamAV clamd socket path or TCP address (host:port)")
	clamavScanDir := flag.String("clamav-scan-dir", os.Getenv("OCTAGUARD_CLAMAV_SCAN_DIR"), "Optional directory for ClamAV INSTREAM scans")
	enableClamAV := flag.Bool("enable-clamav", true, "Enable ClamAV clamd socket client engine")
	vqlBin := flag.String("vql-bin", os.Getenv("OCTAGUARD_VQL_BIN"), "Optional explicit path to Velociraptor binary")
	enableVQL := flag.Bool("enable-vql", true, "Enable Velociraptor VQL on-demand forensic engine")
	flag.Parse()

	log.Printf("OctaGuard Agent %s starting | os=%s arch=%s role=%s", agentVersion, runtime.GOOS, runtime.GOARCH, *role)

	secret := os.Getenv(*hmacKey)
	if secret == "" {
		log.Printf("WARNING: %s is unset; remote commands and signed alert uploads are disabled until paired.", *hmacKey)
	}

	switch *role {
	case "parent":
		// Minimal privileged supervisor & OS enforcement adapter.
		// Self-forks the unprivileged child worker with restricted permissions.
		cfg := parent.Config{
			ServerURL:      *serverURL,
			IngestURL:      *ingestURL,
			OrgID:          *orgID,
			EndpointID:     *endpointID,
			Token:          *token,
			IPCAddr:        *ipcAddr,
			QueuePath:      *queuePath,
			HMACKey:        secret,
			SigmaRulesDir:  *sigmaDir,
			EventFeedPath:  *eventFeed,
			OsqueryBin:     *osqueryBin,
			OsquerySocket:  *osquerySock,
			EnableSigma:    *enableSigma,
			EnableOsquery:  *enableOsquery,
			SuricataEve:    *suricataEve,
			FalcoLog:       *falcoLog,
			EnableSuricata: *enableSuricata,
			EnableFalco:    *enableFalco,
			YaraXRulesDir:  *yaraxRules,
			EnableYaraX:    *enableYaraX,
			ClamdAddr:      *clamdAddr,
			ClamAVScanDir:  *clamavScanDir,
			EnableClamAV:   *enableClamAV,
			VQLBin:         *vqlBin,
			EnableVQL:      *enableVQL,
		}
		if err := parent.Run(cfg); err != nil {
			log.Fatalf("parent supervisor exited with error: %v", err)
		}
	case "worker":
		// Dropped-privilege child worker: handles WebSocket/HTTP transport,
		// Phases 1–4 unified engines (Sigma, osquery, Suricata, Falco, YARA-X, ClamAV, VQL),
		// JSONL queueing, and inspection.
		cfg := worker.Config{
			ServerURL:      *serverURL,
			IngestURL:      *ingestURL,
			OrgID:          *orgID,
			EndpointID:     *endpointID,
			Token:          *token,
			HMACKey:        secret,
			IPCAddr:        *ipcAddr,
			QueuePath:      *queuePath,
			SigmaRulesDir:  *sigmaDir,
			EventFeedPath:  *eventFeed,
			OsqueryBin:     *osqueryBin,
			OsquerySocket:  *osquerySock,
			EnableSigma:    *enableSigma,
			EnableOsquery:  *enableOsquery,
			SuricataEve:    *suricataEve,
			FalcoLog:       *falcoLog,
			EnableSuricata: *enableSuricata,
			EnableFalco:    *enableFalco,
			YaraXRulesDir:  *yaraxRules,
			EnableYaraX:    *enableYaraX,
			ClamdAddr:      *clamdAddr,
			ClamAVScanDir:  *clamavScanDir,
			EnableClamAV:   *enableClamAV,
			VQLBin:         *vqlBin,
			EnableVQL:      *enableVQL,
		}
		if err := worker.Run(cfg); err != nil {
			log.Fatalf("worker exited with error: %v", err)
		}
	default:
		fmt.Fprintf(os.Stderr, "unsupported role: %s (expected parent or worker)\n", *role)
		os.Exit(2)
	}
}

func defaultIPCPath() string {
	if runtime.GOOS == "windows" {
		return `\\.\pipe\octaguard-ipc`
	}
	return "/var/run/octaguard/adapter.sock"
}

func defaultQueuePath() string {
	if runtime.GOOS == "windows" {
		return `C:\ProgramData\OctaGuard\queue.jsonl`
	}
	return "/var/lib/octaguard/queue.jsonl"
}

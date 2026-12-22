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

const agentVersion = "2.4.1-split"

func main() {
	role := flag.String("role", "parent", "Process role: parent (privileged adapter) or worker (unprivileged network/parser)")
	serverURL := flag.String("server", "wss://console.octaguard.local/ws", "OctaGuard control plane WebSocket URL")
	orgID := flag.String("org", "", "Target organization ID")
	token := flag.String("token", "", "One-time enrollment token")
	hmacKey := flag.String("hmac-env", "OCTAGUARD_HMAC_SECRET", "Environment variable holding HMAC-SHA256 signing secret")
	ipcAddr := flag.String("ipc", defaultIPCPath(), "Local Unix domain socket / named pipe for parent-worker IPC")
	queuePath := flag.String("queue", defaultQueuePath(), "Offline JSONL event queue file path")
	flag.Parse()

	log.Printf("OctaGuard Agent %s starting | os=%s arch=%s role=%s", agentVersion, runtime.GOOS, runtime.GOARCH, *role)

	secret := os.Getenv(*hmacKey)
	if secret == "" {
		log.Printf("WARNING: %s is unset; remote commands will be rejected until paired.", *hmacKey)
	}

	switch *role {
	case "parent":
		// Minimal privileged supervisor & OS enforcement adapter.
		// Self-forks the unprivileged child worker with restricted permissions.
		cfg := parent.Config{
			ServerURL: *serverURL,
			OrgID:     *orgID,
			Token:     *token,
			IPCAddr:   *ipcAddr,
			QueuePath: *queuePath,
			HMACKey:   secret,
		}
		if err := parent.Run(cfg); err != nil {
			log.Fatalf("parent supervisor exited with error: %v", err)
		}
	case "worker":
		// Dropped-privilege child worker: handles WebSocket I/O, JSON parsing,
		// offline JSONL queueing, and URL/file inspection. Never executes OS actions directly.
		cfg := worker.Config{
			ServerURL: *serverURL,
			OrgID:     *orgID,
			Token:     *token,
			IPCAddr:   *ipcAddr,
			QueuePath: *queuePath,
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

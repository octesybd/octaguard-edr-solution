package clamav

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/octesy/octaguard-agent/internal/engines"
)

const (
	defaultChunkBytes   = 32 * 1024        // 32 KiB INSTREAM frames
	defaultMaxFileBytes = 25 * 1024 * 1024 // 25 MiB cap per file
	defaultScanInterval = 10 * time.Minute
	defaultDialTimeout  = 4 * time.Second
)

// Config configures the Phase 3 ClamAV (clamd) socket client engine.
type Config struct {
	Hostname     string
	Addr         string // Unix socket path (e.g. /var/run/clamav/clamd.ctl) or TCP host:port (127.0.0.1:3310)
	ScanDirs     []string
	ScanInterval time.Duration
	MaxFileBytes int64
	DialTimeout  time.Duration
}

// Client speaks the native clamd null-terminated protocol (zPING, zVERSION, zINSTREAM).
type Client struct {
	addr    string
	network string
	timeout time.Duration
}

// NewClient builds a clamd client from either a Unix domain socket path or TCP address.
func NewClient(addr string, timeout time.Duration) *Client {
	if timeout <= 0 {
		timeout = defaultDialTimeout
	}
	trimmed := strings.TrimSpace(addr)
	network := "unix"
	if strings.HasPrefix(trimmed, "tcp://") {
		network = "tcp"
		trimmed = strings.TrimPrefix(trimmed, "tcp://")
	} else if strings.HasPrefix(trimmed, "unix://") {
		network = "unix"
		trimmed = strings.TrimPrefix(trimmed, "unix://")
	} else if strings.Contains(trimmed, ":") && !strings.HasPrefix(trimmed, "/") && !strings.HasPrefix(trimmed, `\\`) {
		network = "tcp"
	}
	return &Client{addr: trimmed, network: network, timeout: timeout}
}

func (c *Client) dial(ctx context.Context) (net.Conn, error) {
	d := net.Dialer{Timeout: c.timeout}
	conn, err := d.DialContext(ctx, c.network, c.addr)
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(c.timeout * 3))
	return conn, nil
}

// Ping verifies clamd liveness via zPING\x00 and expects PONG.
func (c *Client) Ping(ctx context.Context) error {
	conn, err := c.dial(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("zPING\x00")); err != nil {
		return err
	}
	reply, err := readNullLine(conn)
	if err != nil {
		return err
	}
	if !strings.EqualFold(strings.TrimSpace(reply), "PONG") {
		return fmt.Errorf("unexpected clamd PING reply: %q", reply)
	}
	return nil
}

// Version fetches the clamd engine and signature DB version via zVERSION\x00.
func (c *Client) Version(ctx context.Context) (string, error) {
	conn, err := c.dial(ctx)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("zVERSION\x00")); err != nil {
		return "", err
	}
	return readNullLine(conn)
}

// ScanReader streams content over zINSTREAM\x00 using 4-byte big-endian chunk headers.
// Returns (signatureName, infected, err).
func (c *Client) ScanReader(ctx context.Context, r io.Reader, maxBytes int64) (string, bool, string, error) {
	if maxBytes <= 0 {
		maxBytes = defaultMaxFileBytes
	}
	conn, err := c.dial(ctx)
	if err != nil {
		return "", false, "", err
	}
	defer conn.Close()

	if _, err := conn.Write([]byte("zINSTREAM\x00")); err != nil {
		return "", false, "", err
	}

	buf := make([]byte, defaultChunkBytes)
	hdr := make([]byte, 4)
	hasher := sha256.New()
	var total int64

	for {
		if ctx.Err() != nil {
			return "", false, "", ctx.Err()
		}
		n, readErr := r.Read(buf)
		if n > 0 {
			total += int64(n)
			if total > maxBytes {
				return "", false, "", fmt.Errorf("stream exceeds max scan limit (%d bytes)", maxBytes)
			}
			hasher.Write(buf[:n])
			binary.BigEndian.PutUint32(hdr, uint32(n))
			if _, err := conn.Write(hdr); err != nil {
				return "", false, "", err
			}
			if _, err := conn.Write(buf[:n]); err != nil {
				return "", false, "", err
			}
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return "", false, "", readErr
		}
	}

	// Zero-length chunk signals end-of-stream.
	if _, err := conn.Write([]byte{0, 0, 0, 0}); err != nil {
		return "", false, "", err
	}

	reply, err := readNullLine(conn)
	if err != nil {
		return "", false, "", err
	}
	sig, infected, parseErr := parseInstreamReply(reply)
	return sig, infected, hex.EncodeToString(hasher.Sum(nil)), parseErr
}

func readNullLine(conn net.Conn) (string, error) {
	reader := bufio.NewReader(conn)
	s, err := reader.ReadString('\x00')
	if err != nil && err != io.EOF {
		return "", err
	}
	return strings.TrimRight(s, "\x00\r\n"), nil
}

func parseInstreamReply(reply string) (string, bool, error) {
	clean := strings.TrimSpace(reply)
	if strings.HasPrefix(clean, "stream:") {
		clean = strings.TrimSpace(strings.TrimPrefix(clean, "stream:"))
	}
	if clean == "OK" {
		return "", false, nil
	}
	if strings.HasSuffix(clean, "FOUND") {
		sig := strings.TrimSpace(strings.TrimSuffix(clean, "FOUND"))
		if sig == "" {
			sig = "ClamAV.Signature.Match"
		}
		return sig, true, nil
	}
	if strings.Contains(strings.ToUpper(clean), "ERROR") {
		return "", false, errors.New(clean)
	}
	return "", false, fmt.Errorf("unrecognized clamd response: %q", reply)
}

// Engine supervises scheduled and on-demand ClamAV scans over clamd without
// bloating the Go agent's RAM with antivirus signature databases.
type Engine struct {
	cfg    Config
	mu     sync.RWMutex
	status engines.EngineStatus
	client *Client
}

func New(cfg Config) *Engine {
	if cfg.Hostname == "" {
		cfg.Hostname = "unknown-host"
	}
	if cfg.ScanInterval <= 0 {
		cfg.ScanInterval = defaultScanInterval
	}
	if cfg.MaxFileBytes <= 0 {
		cfg.MaxFileBytes = defaultMaxFileBytes
	}
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = defaultDialTimeout
	}
	if len(cfg.ScanDirs) == 0 {
		cfg.ScanDirs = defaultScanDirs()
	}
	return &Engine{
		cfg: cfg,
		status: engines.EngineStatus{
			Name:      engines.EngineClamAV,
			State:     engines.StateStarting,
			Detail:    "probing clamd socket",
			UpdatedAt: time.Now().UTC().Format(time.RFC3339),
		},
	}
}

func (e *Engine) Name() engines.EngineName { return engines.EngineClamAV }

func (e *Engine) Status() engines.EngineStatus {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.status
}

func (e *Engine) setStatus(state engines.EngineState, detail, lastErr string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.status.State = state
	e.status.Detail = detail
	e.status.LastError = lastErr
	e.status.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
}

func (e *Engine) ensureClient(ctx context.Context) (*Client, string, error) {
	e.mu.RLock()
	existing := e.client
	e.mu.RUnlock()
	if existing != nil {
		ver, err := existing.Version(ctx)
		if err == nil {
			return existing, ver, nil
		}
	}

	candidates := candidateAddrs(e.cfg.Addr)
	for _, addr := range candidates {
		cl := NewClient(addr, e.cfg.DialTimeout)
		if err := cl.Ping(ctx); err != nil {
			continue
		}
		ver, _ := cl.Version(ctx)
		e.mu.Lock()
		e.client = cl
		e.mu.Unlock()
		return cl, ver, nil
	}
	return nil, "", fmt.Errorf("%w: no reachable clamd socket or TCP listener", engines.ErrUnavailable)
}

// Start connects to clamd, runs an initial sweep, and repeats periodically.
func (e *Engine) Start(ctx context.Context, emit engines.EventSink) error {
	cl, ver, err := e.ensureClient(ctx)
	if err != nil {
		e.setStatus(engines.StateUnavailable, "clamd daemon not reachable", err.Error())
		return err
	}
	detail := fmt.Sprintf("connected (%s)", cl.addr)
	if ver != "" {
		detail = fmt.Sprintf("connected · %s", ver)
	}
	e.setStatus(engines.StateRunning, detail, "")

	_, _ = e.runSweep(ctx, cl, e.cfg.ScanDirs, emit)

	ticker := time.NewTicker(e.cfg.ScanInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			e.setStatus(engines.StateStopped, "stopped", "")
			return nil
		case <-ticker.C:
			if pingErr := cl.Ping(ctx); pingErr != nil {
				e.setStatus(engines.StateDegraded, "clamd connection lost", pingErr.Error())
				return pingErr
			}
			scanned, sweepErr := e.runSweep(ctx, cl, e.cfg.ScanDirs, emit)
			if sweepErr != nil && ctx.Err() == nil {
				e.setStatus(engines.StateDegraded, fmt.Sprintf("sweep partial (%d files)", scanned), sweepErr.Error())
			} else {
				e.setStatus(engines.StateRunning, fmt.Sprintf("active (last sweep %d files)", scanned), "")
			}
		}
	}
}

// ScanPath executes an on-demand clamd INSTREAM scan on a file or directory.
func (e *Engine) ScanPath(ctx context.Context, target string, emit engines.EventSink) (int, error) {
	cl, _, err := e.ensureClient(ctx)
	if err != nil {
		return 0, err
	}
	clean := filepath.Clean(strings.TrimSpace(target))
	if clean == "" || clean == "." {
		return 0, errors.New("empty ClamAV scan target path")
	}
	return e.runSweep(ctx, cl, []string{clean}, emit)
}

func (e *Engine) runSweep(ctx context.Context, cl *Client, dirs []string, emit engines.EventSink) (int, error) {
	scanned := 0
	for _, root := range dirs {
		if ctx.Err() != nil {
			return scanned, ctx.Err()
		}
		info, err := os.Stat(root)
		if err != nil {
			continue
		}
		if !info.IsDir() {
			if err := e.scanFile(ctx, cl, root, info.Size(), emit); err == nil {
				scanned++
			}
			continue
		}
		_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if walkErr != nil || d.IsDir() || d.Type()&os.ModeSymlink != 0 {
				return nil
			}
			fi, err := d.Info()
			if err != nil || !fi.Mode().IsRegular() || fi.Size() == 0 || fi.Size() > e.cfg.MaxFileBytes {
				return nil
			}
			if err := e.scanFile(ctx, cl, path, fi.Size(), emit); err == nil {
				scanned++
			}
			return nil
		})
	}
	return scanned, nil
}

func (e *Engine) scanFile(ctx context.Context, cl *Client, path string, size int64, emit engines.EventSink) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()

	sig, infected, digest, err := cl.ScanReader(ctx, f, e.cfg.MaxFileBytes)
	if err != nil || !infected {
		return err
	}

	emit(engines.NewAlert(
		engines.EngineClamAV,
		"CLAMAV-"+sanitizeRuleID(sig),
		fmt.Sprintf("ClamAV Malware Detected: %s", sig),
		fmt.Sprintf("clamd INSTREAM flagged %s as %s", path, sig),
		engines.SeverityCritical,
		e.cfg.Hostname,
		[]string{"T1204"},
		map[string]any{
			"path":      path,
			"signature": sig,
			"sha256":    digest,
			"sizeBytes": size,
		},
	))
	return nil
}

func sanitizeRuleID(sig string) string {
	var b strings.Builder
	for _, r := range sig {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	out := b.String()
	if len(out) > 48 {
		out = out[:48]
	}
	if out == "" {
		return "HIT"
	}
	return out
}

func candidateAddrs(explicit string) []string {
	if strings.TrimSpace(explicit) != "" {
		return []string{strings.TrimSpace(explicit)}
	}
	if runtime.GOOS == "windows" {
		return []string{"127.0.0.1:3310"}
	}
	return []string{
		"/var/run/clamav/clamd.ctl",
		"/run/clamd.scan/clamd.sock",
		"/tmp/clamd.sock",
		"127.0.0.1:3310",
	}
}

func defaultScanDirs() []string {
	candidates := []string{"/tmp", "/var/tmp"}
	var existing []string
	for _, dir := range candidates {
		if st, err := os.Stat(dir); err == nil && st.IsDir() {
			existing = append(existing, dir)
		}
	}
	return existing
}

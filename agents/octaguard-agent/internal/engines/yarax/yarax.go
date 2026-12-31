package yarax

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/octesy/octaguard-agent/internal/engines"
)

const (
	defaultMaxFileBytes = 25 * 1024 * 1024 // 25 MiB cap per file
	defaultScanInterval = 5 * time.Minute
)

// Match represents a single YARA-X rule match returned by the native scanner
// (or a mock Scanner in tests).
type Match struct {
	RuleID      string
	Namespace   string
	Description string
	Severity    engines.Severity
	MITRE       []string
	Tags        []string
}

// Scanner abstracts the YARA-X C-API/FFI backend so default pure-Go builds
// remain dependency-free while `-tags yarax` builds bind libyara_x_capi directly.
type Scanner interface {
	ScanFile(ctx context.Context, path string) ([]Match, error)
	RuleCount() int
	Close() error
}

// Config configures the Phase 3 YARA-X pattern-matching engine.
type Config struct {
	Hostname     string
	RulesDir     string
	ScanDirs     []string
	ScanInterval time.Duration
	MaxFileBytes int64
	// Scanner allows injecting a custom or mock Scanner in unit tests.
	Scanner Scanner
}

// Engine supervises scheduled and on-demand YARA-X scans, normalizing hits
// into OctaGuard alerts routed to the Malware & Brute Force module.
type Engine struct {
	cfg     Config
	mu      sync.RWMutex
	status  engines.EngineStatus
	scanner Scanner
}

// New constructs a YARA-X engine instance with safe production defaults.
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
	if cfg.RulesDir == "" {
		cfg.RulesDir = discoverRulesDir()
	}
	if len(cfg.ScanDirs) == 0 {
		cfg.ScanDirs = defaultScanDirs()
	}
	return &Engine{
		cfg: cfg,
		status: engines.EngineStatus{
			Name:      engines.EngineYaraX,
			State:     engines.StateStarting,
			Detail:    "initializing YARA-X pattern engine",
			UpdatedAt: time.Now().UTC().Format(time.RFC3339),
		},
	}
}

func (e *Engine) Name() engines.EngineName { return engines.EngineYaraX }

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

func (e *Engine) ensureScanner() (Scanner, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.scanner != nil {
		return e.scanner, nil
	}
	if e.cfg.Scanner != nil {
		e.scanner = e.cfg.Scanner
		return e.scanner, nil
	}
	sc, err := newNativeScanner(e.cfg.RulesDir)
	if err != nil {
		return nil, err
	}
	e.scanner = sc
	return sc, nil
}

// Start runs an initial YARA-X scan sweep and repeats on cfg.ScanInterval until
// ctx is canceled. If the binary was compiled without `-tags yarax` (and no
// Scanner was injected), it returns engines.ErrUnavailable so the Manager
// marks the engine unavailable without crash-looping.
func (e *Engine) Start(ctx context.Context, emit engines.EventSink) error {
	sc, err := e.ensureScanner()
	if err != nil {
		if errors.Is(err, engines.ErrUnavailable) {
			e.setStatus(engines.StateUnavailable, "YARA-X native library not linked (build with -tags yarax)", err.Error())
			return err
		}
		e.setStatus(engines.StateDegraded, "failed to load YARA-X rules", err.Error())
		return err
	}
	defer func() {
		// Only close scanners created internally; leave caller-injected mocks alone.
		if e.cfg.Scanner == nil {
			_ = sc.Close()
		}
	}()

	e.setStatus(engines.StateRunning, fmt.Sprintf("active (%d rules, %d scan dirs)", sc.RuleCount(), len(e.cfg.ScanDirs)), "")

	if _, err := e.runSweep(ctx, sc, e.cfg.ScanDirs, emit); err != nil && ctx.Err() == nil {
		e.setStatus(engines.StateDegraded, "scan sweep error", err.Error())
	}

	ticker := time.NewTicker(e.cfg.ScanInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			e.setStatus(engines.StateStopped, "stopped", "")
			return nil
		case <-ticker.C:
			scanned, sweepErr := e.runSweep(ctx, sc, e.cfg.ScanDirs, emit)
			if sweepErr != nil && ctx.Err() == nil {
				e.setStatus(engines.StateDegraded, fmt.Sprintf("sweep partial (%d files)", scanned), sweepErr.Error())
			} else {
				e.setStatus(engines.StateRunning, fmt.Sprintf("active (%d rules, last sweep %d files)", sc.RuleCount(), scanned), "")
			}
		}
	}
}

// ScanPath executes an on-demand YARA-X scan of a single file or directory tree.
func (e *Engine) ScanPath(ctx context.Context, target string, emit engines.EventSink) (int, error) {
	sc, err := e.ensureScanner()
	if err != nil {
		return 0, err
	}
	clean := filepath.Clean(strings.TrimSpace(target))
	if clean == "" || clean == "." {
		return 0, errors.New("empty scan target path")
	}
	return e.runSweep(ctx, sc, []string{clean}, emit)
}

func (e *Engine) runSweep(ctx context.Context, sc Scanner, dirs []string, emit engines.EventSink) (int, error) {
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
			if err := e.scanOne(ctx, sc, root, info.Size(), emit); err == nil {
				scanned++
			}
			continue
		}
		_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if walkErr != nil || d.IsDir() {
				return nil
			}
			if d.Type()&os.ModeSymlink != 0 {
				return nil
			}
			fi, err := d.Info()
			if err != nil || !fi.Mode().IsRegular() || fi.Size() == 0 || fi.Size() > e.cfg.MaxFileBytes {
				return nil
			}
			if err := e.scanOne(ctx, sc, path, fi.Size(), emit); err == nil {
				scanned++
			}
			return nil
		})
	}
	return scanned, nil
}

func (e *Engine) scanOne(ctx context.Context, sc Scanner, path string, size int64, emit engines.EventSink) error {
	matches, err := sc.ScanFile(ctx, path)
	if err != nil || len(matches) == 0 {
		return err
	}
	digest, _ := fileSHA256(path, e.cfg.MaxFileBytes)
	for _, m := range matches {
		sev := m.Severity
		if sev == "" {
			sev = engines.SeverityHigh
		}
		ruleID := strings.TrimSpace(m.RuleID)
		if ruleID == "" {
			ruleID = "YARAX-MATCH"
		}
		title := strings.TrimSpace(m.Description)
		if title == "" {
			title = fmt.Sprintf("YARA-X rule match: %s", ruleID)
		}
		evidence := map[string]any{
			"path":      path,
			"sizeBytes": size,
			"namespace": m.Namespace,
		}
		if digest != "" {
			evidence["sha256"] = digest
		}
		if len(m.Tags) > 0 {
			evidence["tags"] = m.Tags
		}
		emit(engines.NewAlert(
			engines.EngineYaraX,
			ruleID,
			title,
			fmt.Sprintf("YARA-X matched %s on %s", ruleID, path),
			sev,
			e.cfg.Hostname,
			m.MITRE,
			evidence,
		))
	}
	return nil
}

func fileSHA256(path string, maxBytes int64) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.CopyN(h, f, maxBytes+1); err != nil && err != io.EOF {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func discoverRulesDir() string {
	candidates := []string{
		"/etc/octaguard/yarax",
		"/var/lib/octaguard/yarax",
		filepath.Join("C:\\ProgramData\\OctaGuard", "yarax"),
	}
	for _, dir := range candidates {
		if st, err := os.Stat(dir); err == nil && st.IsDir() {
			return dir
		}
	}
	return ""
}

func defaultScanDirs() []string {
	candidates := []string{
		"/tmp",
		"/var/tmp",
	}
	var existing []string
	for _, dir := range candidates {
		if st, err := os.Stat(dir); err == nil && st.IsDir() {
			existing = append(existing, dir)
		}
	}
	return existing
}

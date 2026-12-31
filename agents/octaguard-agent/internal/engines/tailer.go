package engines

import (
	"bufio"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// FileTailer reads newly appended lines from a rotating JSONL log file (such as
// Suricata eve.json or Falco JSON output) with optional persisted byte-offset
// checkpointing so agent restarts do not replay historical alerts.
type FileTailer struct {
	Path           string
	CheckpointPath string
	MaxLineBytes   int
	offset         int64
	initialized    bool
}

// NewFileTailer creates a FileTailer targeting path. If checkpointPath is set,
// the last read byte offset is restored on Init and updated after each ReadNew.
func NewFileTailer(path, checkpointPath string) *FileTailer {
	return &FileTailer{
		Path:           path,
		CheckpointPath: checkpointPath,
		MaxLineBytes:   1024 * 1024, // 1 MiB for rich Suricata/Falco JSON events
	}
}

// Init positions the tailer at the saved checkpoint offset, or EOF if starting
// fresh so historical noise is not flooded into the console.
func (t *FileTailer) Init(seekEOFIfNew bool) {
	if t.initialized {
		return
	}
	t.initialized = true

	if t.CheckpointPath != "" {
		if b, err := os.ReadFile(t.CheckpointPath); err == nil {
			if n, parseErr := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64); parseErr == nil && n >= 0 {
				t.offset = n
				if fi, statErr := os.Stat(t.Path); statErr == nil && fi.Size() < t.offset {
					t.offset = 0
				}
				return
			}
		}
	}

	if seekEOFIfNew {
		if fi, err := os.Stat(t.Path); err == nil {
			t.offset = fi.Size()
			t.saveCheckpoint()
		}
	}
}

// ReadNew reads all complete lines appended since the last call and passes each
// non-empty trimmed line to onLine. Handles file truncation and log rotation.
func (t *FileTailer) ReadNew(onLine func(line string)) error {
	if !t.initialized {
		t.Init(false)
	}
	f, err := os.Open(t.Path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil {
		return err
	}
	// Detect log rotation or copytruncate.
	if fi.Size() < t.offset {
		t.offset = 0
	}
	if _, err := f.Seek(t.offset, io.SeekStart); err != nil {
		return err
	}

	maxBuf := t.MaxLineBytes
	if maxBuf <= 0 {
		maxBuf = 1024 * 1024
	}
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 32*1024), maxBuf)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line != "" {
			onLine(line)
		}
	}

	if newPos, seekErr := f.Seek(0, io.SeekCurrent); seekErr == nil {
		t.offset = newPos
		t.saveCheckpoint()
	}
	return scanner.Err()
}

func (t *FileTailer) saveCheckpoint() {
	if t.CheckpointPath == "" {
		return
	}
	if err := os.MkdirAll(filepath.Dir(t.CheckpointPath), 0o750); err != nil {
		return
	}
	_ = os.WriteFile(t.CheckpointPath, []byte(strconv.FormatInt(t.offset, 10)), 0o640)
}

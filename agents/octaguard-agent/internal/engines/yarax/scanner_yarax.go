//go:build yarax && cgo

package yarax

/*
#cgo LDFLAGS: -lyara_x_capi
#include <stdlib.h>
#include <stdint.h>
#include <yara_x_capi.h>

extern void octaguardYaraXMatchCB(const struct YRX_RULE* rule, void* user_data);

static inline void go_yarax_rule_cb(const struct YRX_RULE* rule, void* user_data) {
    octaguardYaraXMatchCB(rule, user_data);
}

static inline enum YRX_RESULT octaguard_yarax_scan_file(
    struct YRX_SCANNER* scanner,
    const char* path,
    void* user_data
) {
    yrx_scanner_on_matching_rule(scanner, go_yarax_rule_cb, user_data);
    return yrx_scanner_scan_file(scanner, path);
}
*/
import "C"

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"unsafe"

	"github.com/octesy/octaguard-agent/internal/engines"
)

type nativeScanner struct {
	mu        sync.Mutex
	rules     *C.struct_YRX_RULES
	scanner   *C.struct_YRX_SCANNER
	ruleCount int
}

var (
	cbMu       sync.Mutex
	cbRegistry = map[uintptr]*[]Match{}
	cbNextID   uintptr
)

//export octaguardYaraXMatchCB
func octaguardYaraXMatchCB(rule *C.struct_YRX_RULE, userData unsafe.Pointer) {
	if rule == nil || userData == nil {
		return
	}
	id := uintptr(userData)
	cbMu.Lock()
	bucket := cbRegistry[id]
	cbMu.Unlock()
	if bucket == nil {
		return
	}

	var identPtr *C.uint8_t
	var identLen C.size_t
	C.yrx_rule_identifier(rule, &identPtr, &identLen)
	ident := ""
	if identPtr != nil && identLen > 0 {
		ident = string(C.GoBytes(unsafe.Pointer(identPtr), C.int(identLen)))
	}

	var nsPtr *C.uint8_t
	var nsLen C.size_t
	C.yrx_rule_namespace(rule, &nsPtr, &nsLen)
	ns := ""
	if nsPtr != nil && nsLen > 0 {
		ns = string(C.GoBytes(unsafe.Pointer(nsPtr), C.int(nsLen)))
	}

	*bucket = append(*bucket, Match{
		RuleID:    ident,
		Namespace: ns,
		Severity:  engines.SeverityHigh,
	})
}

func newNativeScanner(rulesDir string) (Scanner, error) {
	if strings.TrimSpace(rulesDir) == "" {
		return nil, fmt.Errorf("%w: no YARA-X rules directory configured", engines.ErrUnavailable)
	}
	var compiler *C.struct_YRX_COMPILER
	if res := C.yrx_compiler_create(0, &compiler); res != C.YRX_SUCCESS || compiler == nil {
		return nil, errors.New("failed to initialize yara_x_capi compiler")
	}
	defer C.yrx_compiler_destroy(compiler)

	count := 0
	walkErr := filepath.WalkDir(rulesDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		ext := strings.ToLower(filepath.Ext(path))
		if ext != ".yar" && ext != ".yara" {
			return nil
		}
		raw, readErr := os.ReadFile(path)
		if readErr != nil {
			return nil
		}
		cSrc := C.CString(string(raw))
		defer C.free(unsafe.Pointer(cSrc))
		if res := C.yrx_compiler_add_source(compiler, cSrc); res == C.YRX_SUCCESS {
			count++
		}
		return nil
	})
	if walkErr != nil {
		return nil, walkErr
	}
	if count == 0 {
		return nil, fmt.Errorf("%w: no .yar/.yara rules loaded from %s", engines.ErrUnavailable, rulesDir)
	}

	rules := C.yrx_compiler_build(compiler)
	if rules == nil {
		return nil, errors.New("yara_x_capi failed to compile rules")
	}

	var scanner *C.struct_YRX_SCANNER
	if res := C.yrx_scanner_create(rules, &scanner); res != C.YRX_SUCCESS || scanner == nil {
		C.yrx_rules_destroy(rules)
		return nil, errors.New("failed to create yara_x_capi scanner")
	}

	return &nativeScanner{
		rules:     rules,
		scanner:   scanner,
		ruleCount: count,
	}, nil
}

func (s *nativeScanner) RuleCount() int { return s.ruleCount }

func (s *nativeScanner) ScanFile(_ context.Context, path string) ([]Match, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.scanner == nil {
		return nil, engines.ErrUnavailable
	}

	var matches []Match
	cbMu.Lock()
	cbNextID++
	id := cbNextID
	cbRegistry[id] = &matches
	cbMu.Unlock()
	defer func() {
		cbMu.Lock()
		delete(cbRegistry, id)
		cbMu.Unlock()
	}()

	cPath := C.CString(path)
	defer C.free(unsafe.Pointer(cPath))

	if res := C.octaguard_yarax_scan_file(s.scanner, cPath, unsafe.Pointer(id)); res != C.YRX_SUCCESS {
		return nil, fmt.Errorf("yara_x_capi scan error code %d for %s", int(res), path)
	}
	return matches, nil
}

func (s *nativeScanner) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.scanner != nil {
		C.yrx_scanner_destroy(s.scanner)
		s.scanner = nil
	}
	if s.rules != nil {
		C.yrx_rules_destroy(s.rules)
		s.rules = nil
	}
	return nil
}

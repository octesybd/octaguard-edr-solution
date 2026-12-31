package sigma

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/octesy/octaguard-agent/internal/engines"
)

// Config configures the embedded pure-Go Sigma detection engine.
type Config struct {
	Hostname      string
	RulesDir      string        // Optional directory containing *.yml / *.yaml Sigma rules
	EventFeedPath string        // Optional JSONL log feed tailed continuously
	PollInterval  time.Duration // Tail poll interval (defaults to 2s)
}

// LogEvent represents a normalized OS/application event evaluated against Sigma rules.
type LogEvent map[string]any

// Rule represents a compiled Sigma rule ready for fast in-memory matching.
type Rule struct {
	ID          string
	Title       string
	Description string
	Level       string
	Status      string
	Tags        []string
	MITRE       []string
	LogSource   map[string]string
	Selections  map[string][]fieldMatcher
	Condition   string
	condTokens  []string
}

type fieldMatcher struct {
	field    string
	mods     []string
	values   []string
	compiled []*regexp.Regexp
	prefixes []netip.Prefix
	matchAll bool
}

// Engine is a zero-dependency pure-Go Sigma detection engine.
type Engine struct {
	cfg      Config
	mu       sync.RWMutex
	rules    []Rule
	state    engines.EngineState
	detail   string
	lastErr  string
	updated  time.Time
	offset   int64
}

// New creates a Sigma Engine preloaded with built-in MITRE-mapped rules and any
// custom *.yml / *.yaml files found in cfg.RulesDir.
func New(cfg Config) *Engine {
	if cfg.Hostname == "" {
		if h, err := os.Hostname(); err == nil {
			cfg.Hostname = h
		} else {
			cfg.Hostname = "unknown-host"
		}
	}
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = 2 * time.Second
	}

	e := &Engine{
		cfg:     cfg,
		state:   engines.StateStarting,
		updated: time.Now().UTC(),
	}
	_ = e.loadAllRules()
	return e
}

func (e *Engine) Name() engines.EngineName {
	return engines.EngineSigma
}

// RuleCount returns the number of compiled rules currently active.
func (e *Engine) RuleCount() int {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return len(e.rules)
}

// Status returns a live health snapshot for the supervisor.
func (e *Engine) Status() engines.EngineStatus {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return engines.EngineStatus{
		Name:      engines.EngineSigma,
		State:     e.state,
		Detail:    fmt.Sprintf("%d rules loaded%s", len(e.rules), e.detail),
		LastError: e.lastErr,
		UpdatedAt: e.updated.Format(time.RFC3339),
	}
}

// ReloadRules refreshes built-in + RulesDir rules atomically without stopping matching.
func (e *Engine) ReloadRules() (int, error) {
	err := e.loadAllRules()
	return e.RuleCount(), err
}

// LoadRuleYAML parses, compiles, and appends a single Sigma YAML rule at runtime.
func (e *Engine) LoadRuleYAML(raw string) (Rule, error) {
	r, err := ParseRuleYAML(raw)
	if err != nil {
		return Rule{}, err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	for i, existing := range e.rules {
		if existing.ID == r.ID {
			e.rules[i] = r
			e.updated = time.Now().UTC()
			return r, nil
		}
	}
	e.rules = append(e.rules, r)
	e.updated = time.Now().UTC()
	return r, nil
}

// EvaluateEvent runs one event through all compiled Sigma rules and returns matched Alerts.
func (e *Engine) EvaluateEvent(evt LogEvent) []engines.Alert {
	e.mu.RLock()
	rules := e.rules
	hostname := e.cfg.Hostname
	e.mu.RUnlock()

	if h, ok := evt["hostname"].(string); ok && h != "" {
		hostname = h
	}

	var alerts []engines.Alert
	for _, r := range rules {
		if !matchLogSource(r.LogSource, evt) {
			continue
		}
		if r.matches(evt) {
			evidence := buildEvidence(evt)
			alerts = append(alerts, engines.NewAlert(
				engines.EngineSigma,
				r.ID,
				r.Title,
				r.Description,
				mapSeverity(r.Level),
				hostname,
				r.MITRE,
				evidence,
			))
		}
	}
	return alerts
}

// Start runs the continuous Sigma engine loop, optionally tailing cfg.EventFeedPath.
func (e *Engine) Start(ctx context.Context, emit engines.EventSink) error {
	if err := e.loadAllRules(); err != nil {
		e.setState(engines.StateDegraded, err.Error())
	} else {
		detail := " (event API active)"
		if e.cfg.EventFeedPath != "" {
			detail = fmt.Sprintf(" (tailing %s)", filepath.Base(e.cfg.EventFeedPath))
		}
		e.mu.Lock()
		e.state = engines.StateRunning
		e.detail = detail
		e.lastErr = ""
		e.updated = time.Now().UTC()
		e.mu.Unlock()
	}

	// Start at EOF if feed already exists so restarts don't replay stale history.
	if e.cfg.EventFeedPath != "" {
		if fi, err := os.Stat(e.cfg.EventFeedPath); err == nil {
			e.offset = fi.Size()
		}
	}

	ticker := time.NewTicker(e.cfg.PollInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			e.setState(engines.StateStopped, "")
			return nil
		case <-ticker.C:
			if e.cfg.EventFeedPath == "" {
				continue
			}
			if err := e.tailFeedOnce(emit); err != nil {
				e.setState(engines.StateDegraded, err.Error())
			} else {
				e.setState(engines.StateRunning, "")
			}
		}
	}
}

func (e *Engine) tailFeedOnce(emit engines.EventSink) error {
	f, err := os.Open(e.cfg.EventFeedPath)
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
	// Handle log truncation / rotation gracefully.
	if fi.Size() < e.offset {
		e.offset = 0
	}
	if _, err := f.Seek(e.offset, io.SeekStart); err != nil {
		return err
	}

	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 16*1024), 512*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var evt LogEvent
		if err := json.Unmarshal([]byte(line), &evt); err != nil {
			continue
		}
		for _, alert := range e.EvaluateEvent(evt) {
			emit(alert)
		}
	}
	if newPos, err := f.Seek(0, io.SeekCurrent); err == nil {
		e.offset = newPos
	}
	return scanner.Err()
}

func (e *Engine) loadAllRules() error {
	compiled := make([]Rule, 0, len(builtinRulesYAML)+8)
	var errs []string

	for _, raw := range builtinRulesYAML {
		r, err := ParseRuleYAML(raw)
		if err != nil {
			errs = append(errs, err.Error())
			continue
		}
		compiled = append(compiled, r)
	}

	if e.cfg.RulesDir != "" {
		dirErr := filepath.WalkDir(e.cfg.RulesDir, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if d.IsDir() {
				return nil
			}
			ext := strings.ToLower(filepath.Ext(p))
			if ext != ".yml" && ext != ".yaml" {
				return nil
			}
			b, readErr := os.ReadFile(p)
			if readErr != nil {
				errs = append(errs, fmt.Sprintf("%s: %v", filepath.Base(p), readErr))
				return nil
			}
			r, parseErr := ParseRuleYAML(string(b))
			if parseErr != nil {
				errs = append(errs, fmt.Sprintf("%s: %v", filepath.Base(p), parseErr))
				return nil
			}
			compiled = append(compiled, r)
			return nil
		})
		if dirErr != nil && !errors.Is(dirErr, os.ErrNotExist) {
			errs = append(errs, dirErr.Error())
		}
	}

	e.mu.Lock()
	e.rules = compiled
	e.updated = time.Now().UTC()
	e.mu.Unlock()

	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

func (e *Engine) setState(state engines.EngineState, lastErr string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.state = state
	e.lastErr = lastErr
	e.updated = time.Now().UTC()
}

func mapSeverity(level string) engines.Severity {
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "critical":
		return engines.SeverityCritical
	case "high":
		return engines.SeverityHigh
	case "medium":
		return engines.SeverityMedium
	case "low":
		return engines.SeverityLow
	default:
		return engines.SeverityInfo
	}
}

func matchLogSource(src map[string]string, evt LogEvent) bool {
	if len(src) == 0 {
		return true
	}
	for k, expected := range src {
		if expected == "" {
			continue
		}
		actual, exists := lookupField(evt, k)
		if !exists {
			// If the event does not specify a logsource key, don't discard cross-platform rules.
			continue
		}
		if !strings.EqualFold(actual, expected) {
			return false
		}
	}
	return true
}

func buildEvidence(evt LogEvent) map[string]any {
	out := make(map[string]any, len(evt))
	keys := []string{
		"image", "Image", "process", "commandLine", "CommandLine",
		"user", "username", "User", "pid", "parentImage", "ParentImage",
		"srcIp", "dstIp", "path", "targetFilename", "eventId", "message",
	}
	for _, k := range keys {
		if v, ok := evt[k]; ok && v != nil {
			out[k] = v
		}
	}
	if len(out) == 0 {
		for k, v := range evt {
			if len(out) >= 8 {
				break
			}
			out[k] = v
		}
	}
	return out
}

// ---------- Rule Evaluation ----------

func (r Rule) matches(evt LogEvent) bool {
	if len(r.condTokens) == 0 {
		return false
	}
	p := &condParser{
		tokens: r.condTokens,
		eval: func(name string) bool {
			matchers, ok := r.Selections[name]
			if !ok {
				return false
			}
			return matchSelection(matchers, evt)
		},
		names: sortedSelectionNames(r.Selections),
	}
	res, err := p.parseOr()
	if err != nil {
		return false
	}
	return res
}

func matchSelection(matchers []fieldMatcher, evt LogEvent) bool {
	if len(matchers) == 0 {
		return false
	}
	for _, m := range matchers {
		if !m.match(evt) {
			return false
		}
	}
	return true
}

func (m fieldMatcher) match(evt LogEvent) bool {
	actual, ok := lookupField(evt, m.field)
	if !ok {
		return false
	}
	if m.matchAll {
		for i, val := range m.values {
			if !m.matchSingle(actual, i, val) {
				return false
			}
		}
		return true
	}
	for i, val := range m.values {
		if m.matchSingle(actual, i, val) {
			return true
		}
	}
	return false
}

func (m fieldMatcher) matchSingle(actual string, idx int, expected string) bool {
	actualLower := strings.ToLower(actual)
	expLower := strings.ToLower(expected)

	hasContains := false
	hasStarts := false
	hasEnds := false
	hasRe := false
	hasCidr := false
	for _, mod := range m.mods {
		switch mod {
		case "contains":
			hasContains = true
		case "startswith":
			hasStarts = true
		case "endswith":
			hasEnds = true
		case "re":
			hasRe = true
		case "cidr":
			hasCidr = true
		}
	}

	if hasRe {
		if idx < len(m.compiled) && m.compiled[idx] != nil {
			return m.compiled[idx].MatchString(actual)
		}
		return false
	}
	if hasCidr {
		addr, err := netip.ParseAddr(strings.TrimSpace(actual))
		if err != nil {
			return false
		}
		for _, pfx := range m.prefixes {
			if pfx.Contains(addr) {
				return true
			}
		}
		return false
	}
	if hasContains {
		return strings.Contains(actualLower, expLower)
	}
	if hasStarts {
		return strings.HasPrefix(actualLower, expLower)
	}
	if hasEnds {
		return strings.HasSuffix(actualLower, expLower)
	}
	// Default Sigma match: case-insensitive equality (or simple * wildcard).
	if strings.Contains(expLower, "*") {
		return wildcardMatch(expLower, actualLower)
	}
	return actualLower == expLower
}

func lookupField(evt LogEvent, field string) (string, bool) {
	if v, ok := evt[field]; ok && v != nil {
		return stringify(v), true
	}
	for k, v := range evt {
		if strings.EqualFold(k, field) && v != nil {
			return stringify(v), true
		}
	}
	return "", false
}

func stringify(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case int:
		return strconv.Itoa(t)
	case int64:
		return strconv.FormatInt(t, 10)
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(t)
	default:
		b, _ := json.Marshal(t)
		return string(b)
	}
}

func wildcardMatch(pattern, s string) bool {
	parts := strings.Split(pattern, "*")
	if len(parts) == 1 {
		return pattern == s
	}
	pos := 0
	for i, part := range parts {
		if part == "" {
			continue
		}
		idx := strings.Index(s[pos:], part)
		if idx == -1 {
			return false
		}
		if i == 0 && idx != 0 {
			return false
		}
		pos += idx + len(part)
	}
	if last := parts[len(parts)-1]; last != "" {
		return strings.HasSuffix(s, last)
	}
	return true
}

func sortedSelectionNames(m map[string][]fieldMatcher) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// ---------- Boolean Condition Parser ----------

func tokenizeCondition(cond string) []string {
	var tokens []string
	var buf strings.Builder
	flush := func() {
		if buf.Len() > 0 {
			tokens = append(tokens, buf.String())
			buf.Reset()
		}
	}
	for _, r := range cond {
		switch r {
		case ' ', '\t', '\r', '\n':
			flush()
		case '(', ')':
			flush()
			tokens = append(tokens, string(r))
		default:
			buf.WriteRune(r)
		}
	}
	flush()
	return tokens
}

type condParser struct {
	tokens []string
	pos    int
	eval   func(string) bool
	names  []string
}

func (p *condParser) peek() string {
	if p.pos >= len(p.tokens) {
		return ""
	}
	return p.tokens[p.pos]
}

func (p *condParser) next() string {
	tok := p.peek()
	if p.pos < len(p.tokens) {
		p.pos++
	}
	return tok
}

func (p *condParser) parseOr() (bool, error) {
	left, err := p.parseAnd()
	if err != nil {
		return false, err
	}
	for strings.EqualFold(p.peek(), "or") {
		p.next()
		right, err := p.parseAnd()
		if err != nil {
			return false, err
		}
		left = left || right
	}
	return left, nil
}

func (p *condParser) parseAnd() (bool, error) {
	left, err := p.parseUnary()
	if err != nil {
		return false, err
	}
	for strings.EqualFold(p.peek(), "and") {
		p.next()
		right, err := p.parseUnary()
		if err != nil {
			return false, err
		}
		left = left && right
	}
	return left, nil
}

func (p *condParser) parseUnary() (bool, error) {
	if strings.EqualFold(p.peek(), "not") {
		p.next()
		v, err := p.parseUnary()
		return !v, err
	}
	if p.peek() == "(" {
		p.next()
		v, err := p.parseOr()
		if err != nil {
			return false, err
		}
		if p.peek() == ")" {
			p.next()
		}
		return v, nil
	}
	tok := p.next()
	if tok == "" {
		return false, errors.New("unexpected end of condition")
	}
	// Handle "1 of selection*", "all of selection*", "1 of them", "all of them".
	if (tok == "1" || strings.EqualFold(tok, "all")) && strings.EqualFold(p.peek(), "of") {
		p.next()
		pat := p.next()
		if pat == "" {
			return false, errors.New("missing pattern after 'of'")
		}
		matchedCount := 0
		total := 0
		for _, name := range p.names {
			if strings.EqualFold(pat, "them") || wildcardMatch(strings.ToLower(pat), strings.ToLower(name)) {
				total++
				if p.eval(name) {
					matchedCount++
				}
			}
		}
		if total == 0 {
			return false, nil
		}
		if tok == "1" {
			return matchedCount >= 1, nil
		}
		return matchedCount == total, nil
	}
	return p.eval(tok), nil
}

// ---------- Self-Contained Sigma YAML Parser ----------

// ParseRuleYAML parses a standard Sigma YAML document into a compiled Rule.
func ParseRuleYAML(raw string) (Rule, error) {
	r := Rule{
		LogSource:  make(map[string]string),
		Selections: make(map[string][]fieldMatcher),
		Level:      "medium",
	}

	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	section := ""
	subKey := ""
	activeFieldKey := ""

	appendFieldValue := func(selName, rawField, val string) error {
		parts := strings.Split(rawField, "|")
		field := strings.TrimSpace(parts[0])
		if field == "" {
			return nil
		}
		var mods []string
		matchAll := false
		for _, m := range parts[1:] {
			ml := strings.ToLower(strings.TrimSpace(m))
			if ml == "all" {
				matchAll = true
			} else if ml != "" {
				mods = append(mods, ml)
			}
		}

		list := r.Selections[selName]
		idx := -1
		for i := range list {
			if list[i].field == field && strings.Join(list[i].mods, ",") == strings.Join(mods, ",") && list[i].matchAll == matchAll {
				idx = i
				break
			}
		}
		if idx == -1 {
			list = append(list, fieldMatcher{
				field:    field,
				mods:     mods,
				matchAll: matchAll,
			})
			idx = len(list) - 1
		}

		cleanVal := unquoteYAML(val)
		list[idx].values = append(list[idx].values, cleanVal)

		for _, mod := range mods {
			if mod == "re" {
				re, err := regexp.Compile(cleanVal)
				if err != nil {
					return fmt.Errorf("invalid regex %q in rule %s: %w", cleanVal, r.ID, err)
				}
				list[idx].compiled = append(list[idx].compiled, re)
			} else if mod == "cidr" {
				pfx, err := netip.ParsePrefix(strings.TrimSpace(cleanVal))
				if err != nil {
					return fmt.Errorf("invalid cidr %q in rule %s: %w", cleanVal, r.ID, err)
				}
				list[idx].prefixes = append(list[idx].prefixes, pfx)
			}
		}
		r.Selections[selName] = list
		return nil
	}

	for _, orig := range lines {
		trimmed := strings.TrimSpace(orig)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		indent := countLeadingSpaces(orig)

		if indent == 0 {
			subKey = ""
			activeFieldKey = ""
			k, v, ok := splitYAMLKV(trimmed)
			if !ok {
				continue
			}
			section = k
			switch k {
			case "id":
				r.ID = unquoteYAML(v)
			case "title":
				r.Title = unquoteYAML(v)
			case "description":
				r.Description = unquoteYAML(v)
			case "level":
				r.Level = strings.ToLower(unquoteYAML(v))
			case "status":
				r.Status = unquoteYAML(v)
			}
			continue
		}

		switch section {
		case "tags":
			if strings.HasPrefix(trimmed, "-") {
				tag := unquoteYAML(strings.TrimSpace(strings.TrimPrefix(trimmed, "-")))
				if tag != "" {
					r.Tags = append(r.Tags, tag)
					if mitre := extractMITRE(tag); mitre != "" {
						r.MITRE = append(r.MITRE, mitre)
					}
				}
			}
		case "logsource":
			if k, v, ok := splitYAMLKV(trimmed); ok && v != "" {
				r.LogSource[strings.ToLower(k)] = unquoteYAML(v)
			}
		case "detection":
			if indent <= 2 {
				k, v, ok := splitYAMLKV(trimmed)
				if !ok {
					continue
				}
				if k == "condition" {
					r.Condition = unquoteYAML(v)
					subKey = ""
					activeFieldKey = ""
				} else {
					subKey = k
					activeFieldKey = ""
				}
				continue
			}
			if subKey == "" {
				continue
			}
			if strings.HasPrefix(trimmed, "-") {
				item := strings.TrimSpace(strings.TrimPrefix(trimmed, "-"))
				if activeFieldKey != "" {
					if err := appendFieldValue(subKey, activeFieldKey, item); err != nil {
						return Rule{}, err
					}
				}
				continue
			}
			k, v, ok := splitYAMLKV(trimmed)
			if !ok {
				continue
			}
			activeFieldKey = k
			if v != "" {
				if strings.HasPrefix(v, "[") && strings.HasSuffix(v, "]") {
					inner := strings.TrimSuffix(strings.TrimPrefix(v, "["), "]")
					for _, piece := range strings.Split(inner, ",") {
						piece = strings.TrimSpace(piece)
						if piece != "" {
							if err := appendFieldValue(subKey, k, piece); err != nil {
								return Rule{}, err
							}
						}
					}
				} else {
					if err := appendFieldValue(subKey, k, v); err != nil {
						return Rule{}, err
					}
				}
			}
		}
	}

	if r.ID == "" {
		r.ID = "SIGMA-" + strings.ToUpper(strings.ReplaceAll(r.Title, " ", "-"))
	}
	if r.Title == "" || r.Condition == "" {
		return Rule{}, fmt.Errorf("sigma rule missing required title or condition")
	}
	r.condTokens = tokenizeCondition(r.Condition)
	if len(r.condTokens) == 0 {
		return Rule{}, fmt.Errorf("sigma rule %s has empty condition", r.ID)
	}
	return r, nil
}

func extractMITRE(tag string) string {
	tl := strings.ToLower(strings.TrimSpace(tag))
	if strings.HasPrefix(tl, "attack.t") {
		return strings.ToUpper(strings.TrimPrefix(tl, "attack."))
	}
	return ""
}

func countLeadingSpaces(s string) int {
	n := 0
	for _, r := range s {
		if r == ' ' {
			n++
		} else if r == '\t' {
			n += 2
		} else {
			break
		}
	}
	return n
}

func splitYAMLKV(line string) (string, string, bool) {
	idx := strings.IndexByte(line, ':')
	if idx <= 0 {
		return "", "", false
	}
	key := strings.TrimSpace(line[:idx])
	val := strings.TrimSpace(line[idx+1:])
	// Strip trailing inline comments outside quotes.
	if val != "" && !strings.HasPrefix(val, "'") && !strings.HasPrefix(val, `"`) {
		if cIdx := strings.Index(val, " #"); cIdx != -1 {
			val = strings.TrimSpace(val[:cIdx])
		}
	}
	return key, val, true
}

func unquoteYAML(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 {
		if (s[0] == '\'' && s[len(s)-1] == '\'') || (s[0] == '"' && s[len(s)-1] == '"') {
			return s[1 : len(s)-1]
		}
	}
	return s
}

// ---------- Curated Built-In Cross-Platform Sigma Rules ----------

var builtinRulesYAML = []string{
	`
id: SIGMA-T1059-001
title: Encoded PowerShell Download or Execution
description: Detects PowerShell invocations using encoded commands or remote web download cradles.
level: critical
status: stable
tags:
  - attack.execution
  - attack.t1059.001
logsource:
  category: process_creation
detection:
  selection_img:
    image|endswith:
      - 'powershell.exe'
      - 'pwsh.exe'
      - 'pwsh'
  selection_flags:
    commandLine|contains:
      - '-enc '
      - '-encodedcommand'
      - 'downloadstring('
      - 'iex('
      - 'invoke-expression'
  condition: selection_img and selection_flags
`,
	`
id: SIGMA-T1003-001
title: Credential Dumping or Shadow Copy Deletion
description: Detects access to LSASS dumps, SAM hives, or volume shadow copy deletion typical of ransomware.
level: critical
status: stable
tags:
  - attack.credential_access
  - attack.t1003
  - attack.t1490
logsource:
  category: process_creation
detection:
  selection_dump:
    commandLine|contains:
      - 'lsass.exe'
      - 'sekurlsa::'
      - 'procdump'
      - 'vssadmin delete shadows'
      - 'wmic shadowcopy delete'
  condition: selection_dump
`,
	`
id: SIGMA-T1059-004
title: Suspicious Reverse Shell Command
description: Detects common interactive reverse shell patterns across Linux and macOS endpoints.
level: critical
status: stable
tags:
  - attack.execution
  - attack.t1059.004
logsource:
  category: process_creation
detection:
  selection_shell:
    commandLine|contains:
      - 'bash -i >& /dev/tcp/'
      - 'nc -e /bin/'
      - 'mkfifo /tmp/'
      - 'python -c "import socket'
      - 'python3 -c "import socket'
  condition: selection_shell
`,
	`
id: SIGMA-T1548-001
title: Critical Privilege or SSH Configuration Modification
description: Detects direct writes or edits to sudoers or SSH daemon configuration.
level: high
status: stable
tags:
  - attack.privilege_escalation
  - attack.t1548
  - attack.t1021.004
logsource:
  category: file_event
detection:
  selection_paths:
    path|endswith:
      - '/etc/sudoers'
      - '/etc/ssh/sshd_config'
      - '/etc/passwd'
  condition: selection_paths
`,
	`
id: SIGMA-T1110-001
title: Brute Force Authentication Failure Burst
description: Detects repeated failed SSH, RDP, or local authentication attempts indicating credential guessing.
level: high
status: stable
tags:
  - attack.credential_access
  - attack.t1110.001
logsource:
  category: authentication
detection:
  selection_fail:
    message|contains:
      - 'failed password for'
      - 'authentication failure'
      - 'invalid user'
      - 'logon failure'
  condition: selection_fail
`,
	`
id: SIGMA-T1218-001
title: Living-off-the-Land Binary Abuse (LOLBin)
description: Detects abused Windows system utilities fetching remote payloads or executing proxy scripts.
level: high
status: stable
tags:
  - attack.defense_evasion
  - attack.t1218
logsource:
  category: process_creation
detection:
  selection_bin:
    image|endswith:
      - 'certutil.exe'
      - 'mshta.exe'
      - 'bitsadmin.exe'
      - 'rundll32.exe'
  selection_net:
    commandLine|contains:
      - 'http://'
      - 'https://'
      - '-urlcache'
      - '/transfer'
  condition: selection_bin and selection_net
`,
}

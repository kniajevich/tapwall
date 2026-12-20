package firewall

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/kniajevich/tapwall/internal/cassette"
)

const (
	RuleLoop   = "FW_LOOP"
	RuleSecret = "FW_SECRET"
	RuleDrift  = "FW_DRIFT"
	RuleDanger = "FW_DANGER"
)

// --- 1. Loop Guard ---

const (
	loopWindowSize   = 32
	loopWindowDur    = 10 * time.Second
	loopRepeatThresh = 5
	loopRetryThresh  = 3
)

type loopEntry struct {
	op  uint16
	sig [32]byte
	ts  time.Time
}

type loopGuard struct {
	window              []loopEntry
	lastWasError        bool
	lastRetryOp         uint16
	lastRetrySig        [32]byte
	retryWithErrorCount int
}

var volatileJSONKeys = map[string]struct{}{
	"ts":              {},
	"timestamp":       {},
	"time":            {},
	"created_at":      {},
	"nonce":           {},
	"req_id":          {},
	"request_id":      {},
	"trace_id":        {},
	"idempotency_key": {},
}

func (g *loopGuard) check(source, op uint16, payload []byte, now time.Time) (Finding, bool) {
	if isErrorPayload(source, op, payload) {
		g.lastWasError = true
		return Finding{}, false
	}

	sig := normalizedSignature(payload)

	// Check error -> identical retry cycle.
	if g.lastWasError {
		g.lastWasError = false
		if g.retryWithErrorCount > 0 && g.lastRetryOp == op && g.lastRetrySig == sig {
			g.retryWithErrorCount++
		} else {
			g.lastRetryOp = op
			g.lastRetrySig = sig
			g.retryWithErrorCount = 1
		}
		if g.retryWithErrorCount >= loopRetryThresh {
			return Finding{
				Rule:   RuleLoop,
				Reason: fmt.Sprintf("error-retry storm (%d consecutive identical retries after errors)", g.retryWithErrorCount),
			}, true
		}
	} else {
		g.lastRetryOp = op
		g.lastRetrySig = sig
		g.retryWithErrorCount = 1
	}

	// Sliding window identical signature count.
	g.window = append(g.window, loopEntry{op: op, sig: sig, ts: now})
	if len(g.window) > loopWindowSize {
		copy(g.window, g.window[len(g.window)-loopWindowSize:])
		g.window = g.window[:loopWindowSize]
	}

	count := 0
	cutoff := now.Add(-loopWindowDur)
	for _, e := range g.window {
		if e.ts.Before(cutoff) {
			continue
		}
		if e.op == op && e.sig == sig {
			count++
		}
	}
	if count >= loopRepeatThresh {
		return Finding{
			Rule:   RuleLoop,
			Reason: fmt.Sprintf("runaway loop (%d identical calls within %s)", count, loopWindowDur),
		}, true
	}
	return Finding{}, false
}

func isErrorPayload(source, op uint16, payload []byte) bool {
	if source == cassette.SourceStderr {
		return true
	}
	if op == cassette.OpHTTPResp {
		trimmed := bytes.TrimSpace(payload)
		if bytes.HasPrefix(trimmed, []byte("HTTP/1.1 4")) ||
			bytes.HasPrefix(trimmed, []byte("HTTP/1.1 5")) ||
			bytes.HasPrefix(trimmed, []byte("HTTP/1.0 4")) ||
			bytes.HasPrefix(trimmed, []byte("HTTP/1.0 5")) {
			return true
		}
	}
	trimmed := bytes.TrimSpace(payload)
	if len(trimmed) > 0 && len(trimmed) <= 64*1024 && trimmed[0] == '{' {
		var m map[string]any
		if err := json.Unmarshal(trimmed, &m); err == nil {
			if v, ok := m["error"]; ok && v != nil {
				return true
			}
		}
	}
	return false
}

func normalizedSignature(payload []byte) [32]byte {
	trimmed := bytes.TrimSpace(payload)
	if len(trimmed) > 0 && len(trimmed) <= 64*1024 && (trimmed[0] == '{' || trimmed[0] == '[') {
		var v any
		if err := json.Unmarshal(trimmed, &v); err == nil {
			stripVolatile(v, 0)
			if canon, err := json.Marshal(v); err == nil {
				return sha256.Sum256(canon)
			}
		}
	}
	return sha256.Sum256(trimmed)
}

func stripVolatile(v any, depth int) {
	if depth > 5 || v == nil {
		return
	}
	switch t := v.(type) {
	case map[string]any:
		for k := range t {
			if _, drop := volatileJSONKeys[strings.ToLower(k)]; drop {
				delete(t, k)
				continue
			}
			stripVolatile(t[k], depth+1)
		}
	case []any:
		for _, item := range t {
			stripVolatile(item, depth+1)
		}
	}
}

// --- 2. Secret & Token Leak Guard ---

type secretPattern struct {
	name string
	re   *regexp.Regexp
}

var secretPatterns = []secretPattern{
	{"api_key_sk", regexp.MustCompile("\\bsk-(?:proj-|live-|test-|ant-)?[A-Za-z0-9_-]{16,}\\b")},
	{"aws_access_key", regexp.MustCompile("\\bAKIA[0-9A-Z]{16}\\b")},
	{"github_token", regexp.MustCompile("\\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\\b")},
	{"slack_token", regexp.MustCompile("\\bxox[baprs]-[A-Za-z0-9-]{10,}\\b")},
	{"bearer_jwt", regexp.MustCompile("(?i)Bearer\\s+eyJ[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{10,}")},
	{"private_key_pem", regexp.MustCompile("-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----")},
}

type span struct {
	start int
	end   int
}

func evalSecrets(payload []byte, redact bool) ([]Finding, []byte) {
	if len(payload) == 0 || len(payload) > 2*1024*1024 {
		return nil, nil
	}
	var findings []Finding
	var spans []span

	for _, sp := range secretPatterns {
		locs := sp.re.FindAllIndex(payload, -1)
		for _, loc := range locs {
			spans = append(spans, span{start: loc[0], end: loc[1]})
			findings = append(findings, Finding{
				Rule:   RuleSecret,
				Reason: fmt.Sprintf("matched %s pattern", sp.name),
				Match:  maskPreview(payload[loc[0]:loc[1]]),
			})
		}
	}

	// Shannon entropy check for unknown high-entropy tokens.
	entropySpans := scanHighEntropyTokens(payload, spans)
	for _, es := range entropySpans {
		spans = append(spans, es)
		findings = append(findings, Finding{
			Rule:   RuleSecret,
			Reason: "high-entropy token candidate",
			Match:  maskPreview(payload[es.start:es.end]),
		})
	}

	if len(findings) == 0 || !redact {
		return findings, nil
	}
	return findings, applyRedactions(payload, spans)
}

func scanHighEntropyTokens(payload []byte, existing []span) []span {
	var out []span
	i := 0
	for i < len(payload) {
		if !isTokenChar(payload[i]) {
			i++
			continue
		}
		start := i
		for i < len(payload) && isTokenChar(payload[i]) {
			i++
		}
		end := i
		length := end - start
		if length < 24 || length > 256 {
			continue
		}
		if overlapsAny(start, end, existing) {
			continue
		}
		tok := payload[start:end]
		if bytes.Count(tok, []byte("/")) >= 3 {
			continue
		}
		if charClasses(tok) < 3 {
			continue
		}
		if shannonEntropy(tok) > 4.5 {
			out = append(out, span{start: start, end: end})
		}
	}
	return out
}

func isTokenChar(b byte) bool {
	return (b >= 'a' && b <= 'z') ||
		(b >= 'A' && b <= 'Z') ||
		(b >= '0' && b <= '9') ||
		b == '_' || b == '-' || b == '+' || b == '=' || b == '/'
}

func charClasses(b []byte) int {
	var lower, upper, digit, sym int
	for _, c := range b {
		switch {
		case c >= 'a' && c <= 'z':
			lower = 1
		case c >= 'A' && c <= 'Z':
			upper = 1
		case c >= '0' && c <= '9':
			digit = 1
		default:
			sym = 1
		}
	}
	return lower + upper + digit + sym
}

func shannonEntropy(b []byte) float64 {
	if len(b) == 0 {
		return 0
	}
	var freq [256]int
	for _, c := range b {
		freq[c]++
	}
	n := float64(len(b))
	h := 0.0
	for _, count := range freq {
		if count == 0 {
			continue
		}
		p := float64(count) / n
		h -= p * math.Log2(p)
	}
	return h
}

func overlapsAny(start, end int, spans []span) bool {
	for _, s := range spans {
		if start < s.end && end > s.start {
			return true
		}
	}
	return false
}

func maskPreview(b []byte) string {
	if len(b) <= 8 {
		return "[REDACTED]"
	}
	return string(b[:4]) + "..." + string(b[len(b)-4:])
}

func applyRedactions(payload []byte, spans []span) []byte {
	if len(spans) == 0 {
		return nil
	}
	sorted := make([]span, len(spans))
	copy(sorted, spans)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].start == sorted[j].start {
			return sorted[i].end > sorted[j].end
		}
		return sorted[i].start < sorted[j].start
	})

	merged := make([]span, 0, len(sorted))
	for _, s := range sorted {
		if len(merged) == 0 || s.start > merged[len(merged)-1].end {
			merged = append(merged, s)
		} else if s.end > merged[len(merged)-1].end {
			merged[len(merged)-1].end = s.end
		}
	}

	var out bytes.Buffer
	out.Grow(len(payload))
	pos := 0
	for _, s := range merged {
		out.Write(payload[pos:s.start])
		out.WriteString("[REDACTED]")
		pos = s.end
	}
	out.Write(payload[pos:])
	return out.Bytes()
}

// --- 3. Payload Size & Schema Drift Guard ---

type driftKey struct {
	source uint16
	op     uint16
}

type driftState struct {
	count    int
	emaSize  float64
	isJSON   bool
	baseKeys map[string]struct{}
}

type driftGuard struct {
	stats map[driftKey]*driftState
}

func newDriftGuard() driftGuard {
	return driftGuard{stats: make(map[driftKey]*driftState)}
}

func (g *driftGuard) check(source, op uint16, payload []byte) (Finding, bool) {
	k := driftKey{source: source, op: op}
	st, ok := g.stats[k]
	if !ok {
		st = &driftState{baseKeys: make(map[string]struct{})}
		g.stats[k] = st
	}

	sz := float64(len(payload))
	trimmed := bytes.TrimSpace(payload)
	var obj map[string]any
	isObj := len(trimmed) > 0 && len(trimmed) <= 256*1024 && trimmed[0] == '{' && json.Unmarshal(trimmed, &obj) == nil

	if st.count < 3 {
		if st.count == 0 {
			st.emaSize = sz
		} else {
			st.emaSize = 0.5*st.emaSize + 0.5*sz
		}
		if isObj {
			st.isJSON = true
			for key := range obj {
				st.baseKeys[key] = struct{}{}
			}
		}
		st.count++
		return Finding{}, false
	}

	base := st.emaSize
	if base < 1024 {
		base = 1024
	}
	if len(payload) > 1024*1024 && sz > 10.0*base {
		return Finding{
			Rule:   RuleDrift,
			Reason: fmt.Sprintf("payload size spike (%d bytes vs %.0f EMA)", len(payload), st.emaSize),
		}, true
	}

	if st.isJSON && len(trimmed) > 0 {
		if isObj {
			if len(st.baseKeys) >= 2 {
				j := jaccardKeys(st.baseKeys, obj)
				if j < 0.30 {
					return Finding{
						Rule:   RuleDrift,
						Reason: fmt.Sprintf("JSON schema drift (Jaccard=%.2f < 0.30)", j),
					}, true
				}
			}
		} else if trimmed[0] != '[' {
			return Finding{
				Rule:   RuleDrift,
				Reason: "format drift (expected JSON object in established JSON stream)",
			}, true
		}
	}

	st.emaSize = 0.8*st.emaSize + 0.2*sz
	return Finding{}, false
}

func jaccardKeys(base map[string]struct{}, cur map[string]any) float64 {
	inter := 0
	union := len(base)
	for k := range cur {
		if _, ok := base[k]; ok {
			inter++
		} else {
			union++
		}
	}
	if union == 0 {
		return 1.0
	}
	return float64(inter) / float64(union)
}

// --- 4. Destructive Command Guard ---

type dangerPattern struct {
	name string
	re   *regexp.Regexp
}

var dangerPatterns = []dangerPattern{
	{"rm_rf_root_or_home", regexp.MustCompile("\\brm\\s+-(?:[a-zA-Z]*r[a-zA-Z]*f|[a-zA-Z]*f[a-zA-Z]*r)[a-zA-Z]*\\s+(?:/(?:\\s|$|;|\\*)|~/?(?:\\s|$|;)|\\$HOME)")},
	{"mkfs_device", regexp.MustCompile("\\bmkfs(?:\\.[a-z0-9]+)?\\s+/dev/")},
	{"dd_device", regexp.MustCompile("\\bdd\\s+if=.*\\bof=/dev/")},
	{"sql_drop_truncate", regexp.MustCompile("(?i)\\b(?:DROP\\s+(?:TABLE|DATABASE|SCHEMA)|TRUNCATE\\s+TABLE)\\b")},
	{"pipe_curl_sh", regexp.MustCompile("(?i)(?:curl|wget)\\s+[^\\n|]{1,200}\\|\\s*(?:sh|bash|zsh)\\b")},
	{"sensitive_file_write", regexp.MustCompile("(?:>|>>|tee\\s+)\\s*(?:/etc/passwd|/etc/shadow|~/\\.ssh/|/root/\\.ssh/)")},
}

func evalDanger(source, op uint16, payload []byte) []Finding {
	if len(payload) == 0 || len(payload) > 256*1024 {
		return nil
	}
	_ = source
	_ = op
	var findings []Finding
	for _, dp := range dangerPatterns {
		if loc := dp.re.FindIndex(payload); loc != nil {
			findings = append(findings, Finding{
				Rule:   RuleDanger,
				Reason: fmt.Sprintf("destructive command pattern (%s)", dp.name),
				Match:  string(payload[loc[0]:loc[1]]),
			})
		}
	}
	return findings
}

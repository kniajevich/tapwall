package causality

import (
	"encoding/json"
	"fmt"
	"sync"

	"github.com/kniajevich/tapwall/internal/cassette"
)

const maxCorrelationRing = 128

type corrEntry struct {
	key     string
	eventID uint64
}

// Tracker infers parent_id links without SDK trace headers using process I/O
// causality and correlation keys (HTTP req/resp, JSON id/tool_call_id, binary seq).
type Tracker struct {
	mu             sync.Mutex
	activeRootID   uint64
	lastHTTPRespID uint64
	ring           []corrEntry
}

func NewTracker() *Tracker {
	return &Tracker{
		ring: make([]corrEntry, 0, maxCorrelationRing),
	}
}

func (t *Tracker) AssignParent(source, op uint16, explicitParent uint64, isNoise bool, meta, payload []byte) uint64 {
	if explicitParent != 0 {
		return explicitParent
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	if !isNoise && (op == cassette.OpHTTPResp || op == cassette.OpJSONLMsg || op == cassette.OpBinFrame) {
		keys := extractCorrelationKeys(meta, payload)
		for _, k := range keys {
			if pid, ok := t.lookupKeyLocked(k); ok {
				return pid
			}
		}
	}

	if source == cassette.SourceStdin {
		return 0
	}
	if (source == cassette.SourceStdout || source == cassette.SourceStderr) && t.lastHTTPRespID != 0 {
		return t.lastHTTPRespID
	}
	return t.activeRootID
}

func (t *Tracker) ObserveRecorded(eventID uint64, source, op uint16, isNoise bool, meta, payload []byte) {
	if isNoise || eventID == 0 {
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	switch {
	case source == cassette.SourceStdin:
		t.activeRootID = eventID
		t.lastHTTPRespID = 0
	case op == cassette.OpHTTPResp:
		t.lastHTTPRespID = eventID
	}

	// Only index originating/request/input events for correlation keys so responses
	// always link back to the original request rather than overwriting it.
	if source == cassette.SourceStdin || op == cassette.OpHTTPReq || (op == cassette.OpJSONLMsg && source != cassette.SourceStdout) || op == cassette.OpBinFrame {
		for _, k := range extractCorrelationKeys(meta, payload) {
			if _, exists := t.lookupKeyLocked(k); !exists {
				t.pushKeyLocked(k, eventID)
			}
		}
	} else if op == cassette.OpJSONLMsg {
		// For stdout JSONL messages that carry a fresh request/tool_call_id not yet seen,
		// register them so a subsequent stdin/tool response can correlate back.
		for _, k := range extractCorrelationKeys(meta, payload) {
			if _, exists := t.lookupKeyLocked(k); !exists {
				t.pushKeyLocked(k, eventID)
			}
		}
	}
}

func (t *Tracker) lookupKeyLocked(key string) (uint64, bool) {
	for i := len(t.ring) - 1; i >= 0; i-- {
		if t.ring[i].key == key {
			return t.ring[i].eventID, true
		}
	}
	return 0, false
}

func (t *Tracker) pushKeyLocked(key string, eventID uint64) {
	if len(t.ring) >= maxCorrelationRing {
		copy(t.ring, t.ring[1:])
		t.ring[len(t.ring)-1] = corrEntry{key: key, eventID: eventID}
		return
	}
	t.ring = append(t.ring, corrEntry{key: key, eventID: eventID})
}

var corrFields = []string{"tool_call_id", "call_id", "request_id", "req_id", "id", "bin_seq"}

func extractCorrelationKeys(meta, payload []byte) []string {
	var keys []string
	collect := func(raw []byte) {
		if len(raw) == 0 || len(raw) > 64*1024 {
			return
		}
		// Quick byte check to skip non-JSON payloads.
		trimmed := false
		for _, b := range raw {
			if b == ' ' || b == '\t' || b == '\r' || b == '\n' {
				continue
			}
			trimmed = b == '{'
			break
		}
		if !trimmed {
			return
		}
		var obj map[string]any
		if err := json.Unmarshal(raw, &obj); err != nil {
			return
		}
		walkCorrMap(obj, 0, &keys)
	}
	collect(meta)
	collect(payload)
	return keys
}

func walkCorrMap(m map[string]any, depth int, keys *[]string) {
	if depth > 2 || m == nil {
		return
	}
	for _, f := range corrFields {
		if v, ok := m[f]; ok && v != nil {
			switch val := v.(type) {
			case string:
				if val != "" {
					*keys = append(*keys, f+":"+val)
				}
			case float64:
				*keys = append(*keys, fmt.Sprintf("%s:%.0f", f, val))
			}
		}
	}
	for _, v := range m {
		switch child := v.(type) {
		case map[string]any:
			walkCorrMap(child, depth+1, keys)
		case []any:
			for _, item := range child {
				if sub, ok := item.(map[string]any); ok {
					walkCorrMap(sub, depth+1, keys)
				}
			}
		}
	}
}

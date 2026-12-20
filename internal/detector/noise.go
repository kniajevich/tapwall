package detector

import (
	"bytes"
	"crypto/sha256"
	"strings"
	"time"

	"github.com/kniajevich/tapwall/internal/cassette"
)

type NoiseTracker struct {
	lastHash    [32]byte
	lastLen     int
	lastTime    time.Time
	repeatCount int
}

// IsNoise classifies transient UI/keepalive noise so it can be preserved for byte-replay
// while skipped in diff and excluded from mutating causality parent_id.
func (n *NoiseTracker) IsNoise(format Format, op uint16, payload []byte, now time.Time) bool {
	if now.IsZero() {
		now = time.Now()
	}
	trimmed := bytes.TrimSpace(payload)
	if len(trimmed) == 0 {
		return true
	}

	if format == FormatStdioText || op == cassette.OpIOChunk {
		// Carriage return overwrite without newline (e.g. progress bars, spinners).
		if len(payload) > 0 && payload[len(payload)-1] == '\r' {
			return true
		}
		cleaned := bytes.TrimSpace(stripANSI(payload))
		if len(cleaned) == 0 {
			return true
		}
		s := string(cleaned)
		switch s {
		case "|", "/", "-", "\\", "⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏":
			return true
		}
	}

	if len(trimmed) <= 64 {
		lower := strings.ToLower(string(trimmed))
		switch lower {
		case "ping", "pong", ": keepalive", ":keepalive", "{}", "[]",
			"{\"type\":\"ping\"}", "{\"type\":\"pong\"}":
			return true
		}
	}

	if len(payload) <= 32 {
		h := sha256.Sum256(payload)
		if h == n.lastHash && len(payload) == n.lastLen && now.Sub(n.lastTime) < 2*time.Second {
			n.repeatCount++
			n.lastTime = now
			if n.repeatCount >= 2 {
				return true
			}
			return false
		}
		n.lastHash = h
		n.lastLen = len(payload)
		n.lastTime = now
		n.repeatCount = 0
	}
	return false
}

func stripANSI(b []byte) []byte {
	if bytes.IndexByte(b, 0x1b) < 0 {
		return b
	}
	out := make([]byte, 0, len(b))
	for i := 0; i < len(b); i++ {
		if b[i] != 0x1b {
			out = append(out, b[i])
			continue
		}
		if i+1 >= len(b) {
			break
		}
		next := b[i+1]
		switch {
		case next == '[': // CSI sequence: ESC [ ... finalByte (0x40..0x7E)
			j := i + 2
			for j < len(b) && (b[j] < 0x40 || b[j] > 0x7e) {
				j++
			}
			i = j
		case next == ']': // OSC sequence: ESC ] ... (BEL or ST)
			j := i + 2
			for j < len(b) {
				if b[j] == 0x07 {
					break
				}
				if b[j] == 0x1b && j+1 < len(b) && b[j+1] == '\\' {
					j++
					break
				}
				j++
			}
			i = j
		case next >= 0x40 && next <= 0x5f:
			i++
		}
	}
	return out
}

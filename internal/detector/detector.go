package detector

import (
	"bytes"
	"strings"
	"unicode/utf8"

	"github.com/kniajevich/tapwall/internal/cassette"
)

type Format uint8

const (
	FormatUnknown Format = iota
	FormatStdioText
	FormatHTTP
	FormatJSONL
	FormatBinary
)

func (f Format) String() string {
	switch f {
	case FormatStdioText:
		return "stdio_text"
	case FormatHTTP:
		return "http"
	case FormatJSONL:
		return "jsonl"
	case FormatBinary:
		return "binary"
	default:
		return "unknown"
	}
}

func (f Format) AdapterID() uint32 {
	switch f {
	case FormatStdioText:
		return cassette.AdapterStdio
	case FormatHTTP:
		return cassette.AdapterHTTP
	case FormatJSONL:
		return cassette.AdapterJSONL
	case FormatBinary:
		return cassette.AdapterBinary
	default:
		return cassette.AdapterUnknown
	}
}

var httpMethods = []string{
	"GET ", "POST ", "PUT ", "DELETE ", "PATCH ", "HEAD ", "OPTIONS ",
}

// DetectFormat runs the zero-config detection cascade on a stream prefix.
func DetectFormat(sample []byte) Format {
	if len(sample) == 0 {
		return FormatUnknown
	}
	if looksLikeHTTP(sample) {
		return FormatHTTP
	}
	if looksBinary(sample) {
		return FormatBinary
	}
	trimmed := bytes.TrimSpace(sample)
	if looksLikeJSONPrefix(trimmed) {
		return FormatJSONL
	}
	return FormatStdioText
}

func looksLikeHTTP(sample []byte) bool {
	limit := len(sample)
	if limit > 512 {
		limit = 512
	}
	head := string(sample[:limit])
	lineEnd := strings.IndexByte(head, '\n')
	if lineEnd >= 0 {
		head = head[:lineEnd]
	}
	head = strings.TrimRight(head, "\r")
	if strings.HasPrefix(head, "HTTP/1.0 ") || strings.HasPrefix(head, "HTTP/1.1 ") {
		return len(head) >= 12
	}
	for _, m := range httpMethods {
		if strings.HasPrefix(head, m) && (strings.Contains(head, " HTTP/1.0") || strings.Contains(head, " HTTP/1.1")) {
			return true
		}
	}
	return false
}

func looksBinary(sample []byte) bool {
	limit := len(sample)
	if limit > 256 {
		limit = 256
	}
	chunk := sample[:limit]
	if bytes.IndexByte(chunk, 0x00) >= 0 {
		return true
	}

	// Trim up to 3 trailing incomplete UTF-8 continuation bytes at peek boundary.
	for len(chunk) > 0 && len(chunk) > limit-3 && !utf8.Valid(chunk) {
		if (chunk[len(chunk)-1] & 0xC0) == 0x80 {
			chunk = chunk[:len(chunk)-1]
			continue
		}
		// Could be a truncated leading multibyte rune at the very end.
		if chunk[len(chunk)-1] >= 0xC0 {
			chunk = chunk[:len(chunk)-1]
		}
		break
	}
	if len(chunk) > 0 && !utf8.Valid(chunk) {
		return true
	}

	nonPrint := 0
	for _, b := range sample[:limit] {
		if b == '\t' || b == '\n' || b == '\r' || b == 0x1b {
			continue
		}
		if b < 0x20 || b == 0x7f {
			nonPrint++
		}
	}
	return nonPrint*100 > limit*15
}

func looksLikeJSONPrefix(trimmed []byte) bool {
	if len(trimmed) == 0 {
		return false
	}
	if trimmed[0] == '{' {
		if len(trimmed) == 1 {
			return true
		}
		for i := 1; i < len(trimmed); i++ {
			b := trimmed[i]
			if b == ' ' || b == '\t' || b == '\r' || b == '\n' {
				continue
			}
			return b == '"' || b == '}'
		}
		return true
	}
	if trimmed[0] == '[' {
		if len(trimmed) == 1 {
			return true
		}
		for i := 1; i < len(trimmed); i++ {
			b := trimmed[i]
			if b == ' ' || b == '\t' || b == '\r' || b == '\n' {
				continue
			}
			return b == '{' || b == '[' || b == '"' || b == ']' || b == '-' || (b >= '0' && b <= '9') || b == 't' || b == 'f' || b == 'n'
		}
		return true
	}
	return false
}

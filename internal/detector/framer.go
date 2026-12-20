package detector

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"strconv"
	"strings"

	"github.com/kniajevich/tapwall/internal/cassette"
)

const maxBinaryChunk = 64 * 1024

type Frame struct {
	Format  Format
	Op      uint16
	Meta    []byte
	Payload []byte
}

type frameMeta struct {
	HTTPMethod string `json:"http_method,omitempty"`
	HTTPPath   string `json:"http_path,omitempty"`
	HTTPStatus int    `json:"http_status,omitempty"`
	BinMagic   string `json:"bin_magic,omitempty"`
	BinSeq     uint32 `json:"bin_seq,omitempty"`
}

func encodeMeta(m frameMeta) []byte {
	if m == (frameMeta{}) {
		return nil
	}
	b, err := json.Marshal(m)
	if err != nil {
		return nil
	}
	return b
}

type StreamFramer struct {
	format Format
	buf    []byte
}

func NewStreamFramer(forced Format) *StreamFramer {
	return &StreamFramer{format: forced}
}

func (f *StreamFramer) Format() Format {
	return f.format
}

func (f *StreamFramer) Push(chunk []byte) []Frame {
	if len(chunk) > 0 {
		f.buf = append(f.buf, chunk...)
	}
	if len(f.buf) == 0 {
		return nil
	}

	if f.format == FormatUnknown {
		if looksBinary(f.buf) {
			f.format = FormatBinary
		} else if looksLikeJSONPrefix(bytes.TrimSpace(f.buf)) {
			f.format = FormatJSONL
		} else if bytes.IndexByte(f.buf, '\n') >= 0 || len(f.buf) >= 256 {
			f.format = DetectFormat(f.buf)
		} else {
			return nil
		}
	}

	var out []Frame
	for len(f.buf) > 0 {
		fr, ok := f.popNext(false)
		if !ok {
			break
		}
		out = append(out, fr)
	}
	return out
}

func (f *StreamFramer) Flush() []Frame {
	if len(f.buf) == 0 {
		return nil
	}
	if f.format == FormatUnknown {
		f.format = DetectFormat(f.buf)
	}
	var out []Frame
	for len(f.buf) > 0 {
		fr, ok := f.popNext(true)
		if !ok {
			break
		}
		out = append(out, fr)
	}
	return out
}

func (f *StreamFramer) popNext(flushing bool) (Frame, bool) {
	switch f.format {
	case FormatHTTP:
		return f.popHTTP(flushing)
	case FormatBinary:
		return f.popBinary(flushing)
	case FormatJSONL:
		return f.popJSONL(flushing)
	default:
		return f.popStdioText(flushing)
	}
}

func (f *StreamFramer) popStdioText(flushing bool) (Frame, bool) {
	if len(f.buf) == 0 {
		return Frame{}, false
	}
	nl := bytes.IndexByte(f.buf, '\n')
	cr := bytes.IndexByte(f.buf, '\r')

	cut := -1
	if cr >= 0 && (nl < 0 || cr < nl) {
		// If \r is immediately followed by \n, treat \r\n as one line ending.
		if cr+1 < len(f.buf) && f.buf[cr+1] != '\n' {
			cut = cr + 1
		}
	}
	if cut < 0 && nl >= 0 {
		cut = nl + 1
	}
	if cut < 0 {
		if !flushing {
			return Frame{}, false
		}
		cut = len(f.buf)
	}

	payload := f.consume(cut)
	return Frame{
		Format:  FormatStdioText,
		Op:      cassette.OpIOChunk,
		Payload: payload,
	}, true
}

type scanStatus uint8

const (
	scanNeedMore scanStatus = iota
	scanComplete
	scanNotJSON
)

func (f *StreamFramer) popJSONL(flushing bool) (Frame, bool) {
	start, end, st := scanJSONValue(f.buf)
	switch st {
	case scanComplete:
		_ = start
		payload := f.consume(end)
		return Frame{
			Format:  FormatJSONL,
			Op:      cassette.OpJSONLMsg,
			Payload: payload,
		}, true
	case scanNeedMore:
		if !flushing {
			return Frame{}, false
		}
		payload := f.consume(len(f.buf))
		op := cassette.OpJSONLMsg
		if !json.Valid(bytes.TrimSpace(payload)) {
			op = cassette.OpIOChunk
		}
		return Frame{
			Format:  FormatJSONL,
			Op:      op,
			Payload: payload,
		}, true
	default:
		// Non-JSON line mixed into stream: emit safely as stdio chunk.
		if nl := bytes.IndexByte(f.buf, '\n'); nl >= 0 {
			payload := f.consume(nl + 1)
			return Frame{Format: FormatStdioText, Op: cassette.OpIOChunk, Payload: payload}, true
		}
		if flushing {
			payload := f.consume(len(f.buf))
			return Frame{Format: FormatStdioText, Op: cassette.OpIOChunk, Payload: payload}, true
		}
		return Frame{}, false
	}
}

func scanJSONValue(buf []byte) (int, int, scanStatus) {
	i := 0
	for i < len(buf) && (buf[i] == ' ' || buf[i] == '\t' || buf[i] == '\r' || buf[i] == '\n') {
		i++
	}
	if i == len(buf) {
		return 0, 0, scanNeedMore
	}
	start := i
	if buf[i] != '{' && buf[i] != '[' {
		return 0, 0, scanNotJSON
	}

	depth := 0
	inStr := false
	escaped := false
	for ; i < len(buf); i++ {
		b := buf[i]
		if inStr {
			if escaped {
				escaped = false
			} else if b == '\\' {
				escaped = true
			} else if b == '"' {
				inStr = false
			}
			continue
		}
		switch b {
		case '"':
			inStr = true
		case '{', '[':
			depth++
		case '}', ']':
			depth--
			if depth == 0 {
				jsonEnd := i + 1
				if !json.Valid(buf[start:jsonEnd]) {
					return 0, 0, scanNotJSON
				}
				end := jsonEnd
				if end < len(buf) && buf[end] == '\r' {
					end++
				}
				if end < len(buf) && buf[end] == '\n' {
					end++
				}
				return start, end, scanComplete
			}
			if depth < 0 {
				return 0, 0, scanNotJSON
			}
		}
	}
	return start, 0, scanNeedMore
}

func (f *StreamFramer) popHTTP(flushing bool) (Frame, bool) {
	hdrEnd := bytes.Index(f.buf, []byte("\r\n\r\n"))
	if hdrEnd < 0 {
		if !flushing {
			return Frame{}, false
		}
		payload := f.consume(len(f.buf))
		return Frame{Format: FormatHTTP, Op: cassette.OpIOChunk, Payload: payload}, true
	}

	hdrText := string(f.buf[:hdrEnd])
	lines := strings.Split(hdrText, "\r\n")
	meta := frameMeta{}
	op := cassette.OpHTTPReq
	if len(lines) > 0 {
		first := lines[0]
		if strings.HasPrefix(first, "HTTP/") {
			op = cassette.OpHTTPResp
			parts := strings.SplitN(first, " ", 3)
			if len(parts) >= 2 {
				meta.HTTPStatus, _ = strconv.Atoi(parts[1])
			}
		} else {
			parts := strings.SplitN(first, " ", 3)
			if len(parts) >= 2 {
				meta.HTTPMethod = parts[0]
				meta.HTTPPath = parts[1]
			}
		}
	}

	contentLen := -1
	chunked := false
	for _, ln := range lines[1:] {
		colon := strings.IndexByte(ln, ':')
		if colon < 0 {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(ln[:colon]))
		v := strings.TrimSpace(ln[colon+1:])
		switch k {
		case "content-length":
			if n, err := strconv.Atoi(v); err == nil && n >= 0 {
				contentLen = n
			}
		case "transfer-encoding":
			if strings.Contains(strings.ToLower(v), "chunked") {
				chunked = true
			}
		}
	}

	bodyStart := hdrEnd + 4
	totalEnd := bodyStart
	if chunked {
		relEnd, ok := scanChunkedEnd(f.buf[bodyStart:])
		if !ok {
			if !flushing {
				return Frame{}, false
			}
			totalEnd = len(f.buf)
		} else {
			totalEnd = bodyStart + relEnd
		}
	} else if contentLen >= 0 {
		if len(f.buf) < bodyStart+contentLen {
			if !flushing {
				return Frame{}, false
			}
			totalEnd = len(f.buf)
		} else {
			totalEnd = bodyStart + contentLen
		}
	}

	payload := f.consume(totalEnd)
	return Frame{
		Format:  FormatHTTP,
		Op:      op,
		Meta:    encodeMeta(meta),
		Payload: payload,
	}, true
}

func scanChunkedEnd(body []byte) (int, bool) {
	pos := 0
	for {
		rel := bytes.Index(body[pos:], []byte("\r\n"))
		if rel < 0 {
			return 0, false
		}
		line := string(body[pos : pos+rel])
		if semi := strings.IndexByte(line, ';'); semi >= 0 {
			line = line[:semi]
		}
		line = strings.TrimSpace(line)
		sz, err := strconv.ParseInt(line, 16, 64)
		if err != nil || sz < 0 {
			return 0, false
		}
		pos += rel + 2
		if sz == 0 {
			if len(body) >= pos+2 && body[pos] == '\r' && body[pos+1] == '\n' {
				return pos + 2, true
			}
			if idx := bytes.Index(body[pos:], []byte("\r\n\r\n")); idx >= 0 {
				return pos + idx + 4, true
			}
			return 0, false
		}
		if len(body) < pos+int(sz)+2 {
			return 0, false
		}
		pos += int(sz) + 2
	}
}

func (f *StreamFramer) popBinary(flushing bool) (Frame, bool) {
	if len(f.buf) == 0 {
		return Frame{}, false
	}
	// Adaptive sync-header frame extraction: [sync 2B: AA55/55AA][len u16 LE][seq u32 LE][payload].
	if len(f.buf) >= 2 && ((f.buf[0] == 0xAA && f.buf[1] == 0x55) || (f.buf[0] == 0x55 && f.buf[1] == 0xAA)) {
		if len(f.buf) < 8 {
			if !flushing {
				return Frame{}, false
			}
			payload := f.consume(len(f.buf))
			return Frame{Format: FormatBinary, Op: cassette.OpBinFrame, Payload: payload}, true
		}
		payloadLen := int(binary.LittleEndian.Uint16(f.buf[2:4]))
		seq := binary.LittleEndian.Uint32(f.buf[4:8])
		total := 8 + payloadLen
		if len(f.buf) < total {
			if !flushing {
				return Frame{}, false
			}
			total = len(f.buf)
		}
		magicStr := "aa55"
		if f.buf[0] == 0x55 {
			magicStr = "55aa"
		}
		payload := f.consume(total)
		return Frame{
			Format:  FormatBinary,
			Op:      cassette.OpBinFrame,
			Meta:    encodeMeta(frameMeta{BinMagic: magicStr, BinSeq: seq}),
			Payload: payload,
		}, true
	}

	n := len(f.buf)
	if n > maxBinaryChunk {
		n = maxBinaryChunk
	}
	payload := f.consume(n)
	return Frame{
		Format:  FormatBinary,
		Op:      cassette.OpBinFrame,
		Payload: payload,
	}, true
}

func (f *StreamFramer) consume(n int) []byte {
	out := make([]byte, n)
	copy(out, f.buf[:n])
	remain := len(f.buf) - n
	if remain == 0 {
		f.buf = f.buf[:0]
	} else {
		copy(f.buf[:remain], f.buf[n:])
		f.buf = f.buf[:remain]
	}
	return out
}

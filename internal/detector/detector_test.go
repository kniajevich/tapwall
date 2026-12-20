package detector

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"testing"
	"time"

	"github.com/kniajevich/tapwall/internal/cassette"
)

func TestDetectFormatCascade(t *testing.T) {
	cases := []struct {
		name string
		in   []byte
		want Format
	}{
		{"empty", nil, FormatUnknown},
		{"http_req", []byte("POST /v1/chat/completions HTTP/1.1\r\nHost: api\r\n\r\n"), FormatHTTP},
		{"http_resp", []byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"), FormatHTTP},
		{"binary_nul", []byte{0xAA, 0x55, 0x04, 0x00, 0x01, 0x00, 0x00, 0x00, 0xde, 0xad, 0xbe, 0xef}, FormatBinary},
		{"jsonl_obj", []byte("{\"tool\":\"search\",\"q\":\"tapwall\"}\n"), FormatJSONL},
		{"jsonl_partial", []byte("  {\"id\": 1,"), FormatJSONL},
		{"stdio_utf8", []byte("Привет мир! step=1 done\n"), FormatStdioText},
		{"stdio_ansi", []byte("\x1b[32mOK\x1b[0m build succeeded\n"), FormatStdioText},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := DetectFormat(tc.in)
			if got != tc.want {
				t.Fatalf("DetectFormat(%q) = %v, want %v", tc.in, got, tc.want)
			}
		})
	}
}

func TestStreamFramer_SplitJSONLWithBracesInString(t *testing.T) {
	f := NewStreamFramer(FormatUnknown)
	part1 := []byte("{\"id\":1,\"msg\":\"a}")
	part2 := []byte("b\\\"c\"}\n{\"id\":2}\n")

	if frames := f.Push(part1); len(frames) != 0 {
		t.Fatalf("expected 0 frames on partial JSON, got %d", len(frames))
	}
	frames := f.Push(part2)
	if len(frames) != 2 {
		t.Fatalf("expected 2 JSONL frames, got %d", len(frames))
	}
	if frames[0].Op != cassette.OpJSONLMsg || !bytes.Equal(frames[0].Payload, []byte("{\"id\":1,\"msg\":\"a}b\\\"c\"}\n")) {
		t.Fatalf("unexpected frame[0]: %+v %q", frames[0].Op, frames[0].Payload)
	}
	if !bytes.Equal(frames[1].Payload, []byte("{\"id\":2}\n")) {
		t.Fatalf("unexpected frame[1]: %q", frames[1].Payload)
	}
}

func TestStreamFramer_HTTPContentLengthAndChunked(t *testing.T) {
	// 1. Split POST request.
	f := NewStreamFramer(FormatUnknown)
	req := []byte("POST /run HTTP/1.1\r\nHost: localhost\r\nContent-Length: 11\r\n\r\nhello world")
	if fr := f.Push(req[:10]); len(fr) != 0 {
		t.Fatalf("expected wait on split HTTP request line, got %d", len(fr))
	}
	if fr := f.Push(req[10:len(req)-3]); len(fr) != 0 {
		t.Fatalf("expected wait on partial HTTP body, got %d", len(fr))
	}
	frames := f.Push(req[len(req)-3:])
	if len(frames) != 1 || frames[0].Op != cassette.OpHTTPReq {
		t.Fatalf("expected 1 OpHTTPReq frame, got %+v", frames)
	}
	if !bytes.Equal(frames[0].Payload, req) {
		t.Fatalf("HTTP payload mismatch")
	}
	var m frameMeta
	if err := json.Unmarshal(frames[0].Meta, &m); err != nil || m.HTTPMethod != "POST" || m.HTTPPath != "/run" {
		t.Fatalf("unexpected HTTP meta: %s (%v)", frames[0].Meta, err)
	}

	// 2. Chunked HTTP response.
	f2 := NewStreamFramer(FormatHTTP)
	resp := []byte("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n")
	fr2 := f2.Push(resp[:len(resp)-4])
	if len(fr2) != 0 {
		t.Fatalf("expected wait before terminating chunk")
	}
	fr2 = f2.Push(resp[len(resp)-4:])
	if len(fr2) != 1 || fr2[0].Op != cassette.OpHTTPResp || !bytes.Equal(fr2[0].Payload, resp) {
		t.Fatalf("chunked HTTP response mismatch: %+v", fr2)
	}
}

func TestStreamFramer_BinarySyncFrames(t *testing.T) {
	f := NewStreamFramer(FormatUnknown)
	buildFrame := func(seq uint32, body []byte) []byte {
		b := make([]byte, 8+len(body))
		b[0], b[1] = 0xAA, 0x55
		binary.LittleEndian.PutUint16(b[2:4], uint16(len(body)))
		binary.LittleEndian.PutUint32(b[4:8], seq)
		copy(b[8:], body)
		return b
	}
	f1 := buildFrame(10, []byte{0x00, 0x01, 0x02})
	f2 := buildFrame(11, []byte{0xFE, 0xFF})
	combined := append(append([]byte(nil), f1...), f2...)

	// Split right inside f1.
	out := f.Push(combined[:6])
	if len(out) != 0 {
		t.Fatalf("expected 0 frames mid-header, got %d", len(out))
	}
	out = f.Push(combined[6:])
	if len(out) != 2 {
		t.Fatalf("expected 2 binary frames, got %d", len(out))
	}
	if out[0].Format != FormatBinary || out[0].Op != cassette.OpBinFrame || !bytes.Equal(out[0].Payload, f1) {
		t.Fatalf("binary frame[0] mismatch")
	}
	var m frameMeta
	if err := json.Unmarshal(out[1].Meta, &m); err != nil || m.BinSeq != 11 || m.BinMagic != "aa55" {
		t.Fatalf("unexpected binary meta: %s (%v)", out[1].Meta, err)
	}
}

func TestNoiseTracker(t *testing.T) {
	nt := &NoiseTracker{}
	now := time.Unix(1700000000, 0)

	if !nt.IsNoise(FormatStdioText, cassette.OpIOChunk, []byte("   \n"), now) {
		t.Fatalf("whitespace should be noise")
	}
	if !nt.IsNoise(FormatStdioText, cassette.OpIOChunk, []byte("\x1b[2K\rDownloading 45%\r"), now) {
		t.Fatalf("carriage return progress bar should be noise")
	}
	if !nt.IsNoise(FormatStdioText, cassette.OpIOChunk, []byte("\x1b[36m⠋\x1b[0m\n"), now) {
		t.Fatalf("ANSI spinner should be noise")
	}
	if !nt.IsNoise(FormatJSONL, cassette.OpJSONLMsg, []byte("{}\n"), now) {
		t.Fatalf("empty JSON heartbeat should be noise")
	}
	if nt.IsNoise(FormatStdioText, cassette.OpIOChunk, []byte("real output line\n"), now) {
		t.Fatalf("real output must not be noise")
	}

	// Rapid identical heartbeat packets.
	if nt.IsNoise(FormatBinary, cassette.OpBinFrame, []byte{0x01, 0x02}, now) {
		t.Fatalf("first occurrence should not be noise")
	}
	_ = nt.IsNoise(FormatBinary, cassette.OpBinFrame, []byte{0x01, 0x02}, now.Add(100*time.Millisecond))
	if !nt.IsNoise(FormatBinary, cassette.OpBinFrame, []byte{0x01, 0x02}, now.Add(200*time.Millisecond)) {
		t.Fatalf("3rd identical tiny packet in 200ms should be noise")
	}
}

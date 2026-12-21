package adapter

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kniajevich/tapwall/internal/budget"
	"github.com/kniajevich/tapwall/internal/cassette"
	"github.com/kniajevich/tapwall/internal/causality"
	"github.com/kniajevich/tapwall/internal/detector"
	"github.com/kniajevich/tapwall/internal/firewall"
)

func TestHelperProcess(t *testing.T) {
	if os.Getenv("GO_WANT_HELPER_PROCESS") != "1" {
		return
	}
	switch os.Getenv("TAPWALL_TEST_MODE") {
	case "echo_jsonl":
		_, _ = io.ReadAll(os.Stdin)
		fmt.Fprintln(os.Stdout, `{"step":1,"status":"ok"}`)
		fmt.Fprint(os.Stderr, "\x1b[2K\rworking\r")
		fmt.Fprintln(os.Stdout, `{"step":2,"status":"done"}`)
		os.Exit(0)
	case "secret_leak":
		fmt.Fprintln(os.Stdout, `{"token":"sk-live-1234567890abcdef123456"}`)
		time.Sleep(2 * time.Second)
		os.Exit(0)
	default:
		os.Exit(1)
	}
}

func newTestPipeline(t *testing.T, fwMode firewall.Mode, redact bool) (*Pipeline, *cassette.Writer, *bytes.Buffer, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "adapter.twc")
	w, err := cassette.Create(path)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	var warnBuf bytes.Buffer
	p := &Pipeline{
		Writer:    w,
		Causality: causality.NewTracker(),
		Firewall:  firewall.NewEngine(firewall.Config{Mode: fwMode, Redact: redact}),
		WarnOut:   &warnBuf,
	}
	return p, w, &warnBuf, path
}

func TestPipeline_MaxCallsCountsOnlyRequestsNotResponsesOrStderr(t *testing.T) {
	p := &Pipeline{
		Causality: causality.NewTracker(),
		Budget:    budget.NewLimiter(budget.Config{MaxCalls: 2}),
	}

	// Request 1 + Response 1 + Stderr + Notification must only consume 1 call.
	r1, err := p.ProcessFrame(cassette.SourceStdin, cassette.OpJSONLMsg, 0, detector.FormatJSONL, nil, []byte(`{"jsonrpc":"2.0","id":1,"method":"initialize"}`), nil)
	if err != nil || r1.Blocked {
		t.Fatalf("req 1 blocked unexpectedly: %+v err=%v", r1, err)
	}
	resp1, err := p.ProcessFrame(cassette.SourceStdout, cassette.OpJSONLMsg, 0, detector.FormatJSONL, nil, []byte(`{"jsonrpc":"2.0","id":1,"result":{}}`), nil)
	if err != nil || resp1.Blocked {
		t.Fatalf("resp 1 should not count/block: %+v err=%v", resp1, err)
	}
	log1, err := p.ProcessFrame(cassette.SourceStderr, cassette.OpIOChunk, 0, detector.FormatStdioText, nil, []byte("server ready\n"), nil)
	if err != nil || log1.Blocked {
		t.Fatalf("stderr should not count/block: %+v err=%v", log1, err)
	}
	notif, err := p.ProcessFrame(cassette.SourceStdin, cassette.OpJSONLMsg, 0, detector.FormatJSONL, nil, []byte(`{"jsonrpc":"2.0","method":"notifications/initialized"}`), nil)
	if err != nil || notif.Blocked {
		t.Fatalf("notification should not count/block: %+v err=%v", notif, err)
	}

	// Request 2 + Response 2 -> consumes 2nd call.
	r2, err := p.ProcessFrame(cassette.SourceStdin, cassette.OpJSONLMsg, 0, detector.FormatJSONL, nil, []byte(`{"jsonrpc":"2.0","id":2,"method":"tools/call"}`), nil)
	if err != nil || r2.Blocked {
		t.Fatalf("req 2 blocked unexpectedly: %+v err=%v", r2, err)
	}
	resp2, err := p.ProcessFrame(cassette.SourceStdout, cassette.OpJSONLMsg, 0, detector.FormatJSONL, nil, []byte(`{"jsonrpc":"2.0","id":2,"result":{"ok":true}}`), nil)
	if err != nil || resp2.Blocked {
		t.Fatalf("resp 2 should not count/block: %+v err=%v", resp2, err)
	}

	if st := p.Budget.Status(); st.Calls != 2 {
		t.Fatalf("expected exactly 2 counted calls, got %d", st.Calls)
	}

	// Request 3 must be blocked.
	r3, err := p.ProcessFrame(cassette.SourceStdin, cassette.OpJSONLMsg, 0, detector.FormatJSONL, nil, []byte(`{"jsonrpc":"2.0","id":3,"method":"tools/call"}`), nil)
	if err != nil || !r3.Blocked {
		t.Fatalf("req 3 expected Blocked=true, got %+v err=%v", r3, err)
	}
}

func TestRunExec_RecordsStdioAndNoise(t *testing.T) {
	p, w, _, path := newTestPipeline(t, firewall.ModeWarn, false)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	var outBuf, errBuf bytes.Buffer
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	code, err := RunExec(ctx, ExecConfig{
		Args:      []string{exe, "-test.run=^TestHelperProcess$"},
		Env:       []string{"GO_WANT_HELPER_PROCESS=1", "TAPWALL_TEST_MODE=echo_jsonl"},
		Stdin:     strings.NewReader("start\n"),
		Stdout:    &outBuf,
		Stderr:    &errBuf,
		IdleFlush: 10 * time.Millisecond,
	}, p)
	if err != nil || code != 0 {
		t.Fatalf("RunExec failed: code=%d err=%v", code, err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	if !strings.Contains(outBuf.String(), `"step":2`) {
		t.Fatalf("missing passthrough stdout: %q", outBuf.String())
	}

	r, err := cassette.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if r.Count() < 3 {
		t.Fatalf("expected at least 3 recorded events, got %d", r.Count())
	}

	var sawNoise, sawJSONL bool
	_ = r.Iter(func(rec *cassette.Record) error {
		if rec.Flags&cassette.FlagNoise != 0 {
			sawNoise = true
		}
		if rec.Op == cassette.OpJSONLMsg {
			sawJSONL = true
		}
		return nil
	})
	if !sawNoise || !sawJSONL {
		t.Fatalf("expected noise=%v and jsonl=%v", sawNoise, sawJSONL)
	}
}

func TestRunExec_BlocksOnSecret(t *testing.T) {
	p, w, warnBuf, path := newTestPipeline(t, firewall.ModeBlock, true)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	code, err := RunExec(ctx, ExecConfig{
		Args:      []string{exe, "-test.run=^TestHelperProcess$"},
		Env:       []string{"GO_WANT_HELPER_PROCESS=1", "TAPWALL_TEST_MODE=secret_leak"},
		Stdout:    io.Discard,
		Stderr:    io.Discard,
		IdleFlush: 10 * time.Millisecond,
	}, p)
	if !errors.Is(err, ErrBlockedByFirewall) || code == 0 {
		t.Fatalf("expected ErrBlockedByFirewall, got code=%d err=%v", code, err)
	}
	_ = w.Close()

	if !strings.Contains(warnBuf.String(), "FW_SECRET") {
		t.Fatalf("expected FW_SECRET warning, got %q", warnBuf.String())
	}

	r, err := cassette.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	rec, err := r.ReadAtSeq(1)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(rec.Payload, []byte("sk-live-")) {
		t.Fatalf("cassette payload was not redacted: %s", rec.Payload)
	}
	_ = exec.ErrNotFound
}

func TestHTTPProxy_RecordSSEAndBlockSecretAndLoop(t *testing.T) {
	upstreamHits := 0
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits++
		if r.URL.Path == "/sse" {
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("data: {\"delta\":1}\n\n"))
			_, _ = w.Write([]byte("data: [DONE]\n\n"))
			return
		}
		if r.URL.Path == "/sse-leak" {
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("data: {\"delta\":\"safe\"}\n\n"))
			_, _ = w.Write([]byte("data: {\"secret\":\"sk-live-1234567890abcdef123456\"}\n\n"))
			_, _ = w.Write([]byte("data: [DONE]\n\n"))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer up.Close()

	p, w, _, path := newTestPipeline(t, firewall.ModeBlock, true)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ps, err := StartProxy(ctx, ProxyConfig{ListenAddr: "127.0.0.1:0", Upstream: up.URL}, p)
	if err != nil {
		t.Fatalf("StartProxy: %v", err)
	}
	defer ps.Close()

	// 1. Secret leak blocked BEFORE reaching upstream.
	resp, err := http.Post(ps.BaseURL()+"/v1/chat", "application/json", strings.NewReader(`{"key":"sk-live-1234567890abcdef123456"}`))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for secret leak, got %d", resp.StatusCode)
	}
	if upstreamHits != 0 {
		t.Fatalf("secret request should never hit upstream, hits=%d", upstreamHits)
	}

	// 2. SSE streaming passthrough + recording.
	sseResp, err := http.Get(ps.BaseURL() + "/sse")
	if err != nil {
		t.Fatal(err)
	}
	sseBody, _ := io.ReadAll(sseResp.Body)
	_ = sseResp.Body.Close()
	if sseResp.StatusCode != http.StatusOK || !strings.Contains(string(sseBody), "[DONE]") {
		t.Fatalf("unexpected SSE response: status=%d body=%q", sseResp.StatusCode, sseBody)
	}

	// 3. SSE chunk containing secret must be blocked BEFORE reaching client.
	leakResp, err := http.Get(ps.BaseURL() + "/sse-leak")
	if err != nil {
		t.Fatal(err)
	}
	leakBody, _ := io.ReadAll(leakResp.Body)
	_ = leakResp.Body.Close()
	if strings.Contains(string(leakBody), "sk-live-") {
		t.Fatalf("client received leaked secret over SSE: %q", leakBody)
	}
	if !strings.Contains(string(leakBody), "tapwall_error") {
		t.Fatalf("expected tapwall_error termination event in SSE, got %q", leakBody)
	}

	// 4. Loop storm: 5 identical POSTs -> 5th blocked with 429 before upstream.
	for i := 0; i < 5; i++ {
		r2, err := http.Post(ps.BaseURL()+"/v1/tool", "application/json", strings.NewReader(`{"tool":"ping"}`))
		if err != nil {
			t.Fatal(err)
		}
		_ = r2.Body.Close()
		if i < 4 && r2.StatusCode != http.StatusOK {
			t.Fatalf("call %d expected 200, got %d", i, r2.StatusCode)
		}
		if i == 4 && r2.StatusCode != http.StatusTooManyRequests {
			t.Fatalf("call 4 expected 429 FW_LOOP, got %d", r2.StatusCode)
		}
	}
	if upstreamHits != 6 { // 1 SSE + 1 SSE-leak + 4 allowed POSTs
		t.Fatalf("expected 6 upstream hits, got %d", upstreamHits)
	}

	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	r, err := cassette.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if r.Count() < 10 {
		t.Fatalf("expected >=10 events in proxy cassette, got %d", r.Count())
	}

	// Verify /sse-leak recorded HTTP_RESP preserves full HTTP headers, redacted body, and tapwall_error.
	var foundBlockedSSE bool
	_ = r.Iter(func(rec *cassette.Record) error {
		if rec.Op == cassette.OpHTTPResp && rec.Flags&cassette.FlagFWBlock != 0 {
			foundBlockedSSE = true
			s := string(rec.Payload)
			if !strings.HasPrefix(s, "HTTP/1.1 200 OK\r\n") {
				t.Fatalf("blocked SSE cassette record lost HTTP headers: %q", s)
			}
			if !strings.Contains(s, `"delta":"safe"`) || !strings.Contains(s, "[REDACTED]") || !strings.Contains(s, "tapwall_error") {
				t.Fatalf("blocked SSE cassette record missing expected body/redaction/error: %q", s)
			}
			if strings.Contains(s, "sk-live-") {
				t.Fatalf("blocked SSE cassette record leaked secret: %q", s)
			}
		}
		return nil
	})
	if !foundBlockedSSE {
		t.Fatalf("did not find FlagFWBlock OpHTTPResp for /sse-leak in cassette")
	}
}

func TestHTTPProxy_BudgetSpendCapAndMidStreamSSEKill(t *testing.T) {
	var upstreamHits int
	var sawIncludeUsage bool
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits++
		b, _ := io.ReadAll(r.Body)
		if strings.Contains(string(b), `"include_usage":true`) {
			sawIncludeUsage = true
		}
		if r.URL.Path == "/v1/chat/completions" && strings.Contains(string(b), `"stream":true`) {
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			for i := 0; i < 10; i++ {
				_, _ = fmt.Fprintf(w, "data: {\"delta\":%q}\n\n", strings.Repeat("A", 200))
			}
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"usage":{"prompt_tokens":1000,"completion_tokens":500}}`))
	}))
	defer up.Close()

	var warnBuf bytes.Buffer
	// Zero-cassette mode (Writer: nil, like tapwall guard) + $0.01 spend cap.
	p := &Pipeline{
		Firewall: firewall.NewEngine(firewall.Config{Mode: firewall.ModeBlock}),
		Budget:   budget.NewLimiter(budget.Config{CapUSD: 0.01, WarnOut: &warnBuf}),
		WarnOut:  &warnBuf,
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ps, err := StartProxy(ctx, ProxyConfig{ListenAddr: "127.0.0.1:0", Upstream: up.URL}, p)
	if err != nil {
		t.Fatal(err)
	}
	defer ps.Close()

	// Call #1: gpt-5.4 1000 in ($0.0025) + 500 out ($0.0075) = $0.0100 -> reaches exact cap!
	resp1, err := http.Post(ps.BaseURL()+"/v1/chat/completions", "application/json", strings.NewReader(`{"model":"gpt-5.4","q":"first"}`))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp1.Body.Close()
	if resp1.StatusCode != http.StatusOK || resp1.Header.Get("X-Tapwall-Spent-USD") == "" {
		t.Fatalf("expected 200 + X-Tapwall-Spent-USD, got status=%d headers=%v", resp1.StatusCode, resp1.Header)
	}

	// Call #2: MUST be blocked with 402 BEFORE hitting upstream!
	resp2, err := http.Post(ps.BaseURL()+"/v1/chat/completions", "application/json", strings.NewReader(`{"model":"gpt-5.4","q":"second"}`))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusPaymentRequired {
		t.Fatalf("expected 402 Payment Required on cap exceed, got %d", resp2.StatusCode)
	}
	if upstreamHits != 1 {
		t.Fatalf("blocked call #2 must not hit upstream, hits=%d", upstreamHits)
	}

	// Part B: Mid-stream SSE kill + stream_options.include_usage injection + X-Tapwall-Spent-Before-USD header.
	p2 := &Pipeline{
		Budget: budget.NewLimiter(budget.Config{CapUSD: 0.002}),
	}
	ps2, err := StartProxy(ctx, ProxyConfig{ListenAddr: "127.0.0.1:0", Upstream: up.URL}, p2)
	if err != nil {
		t.Fatal(err)
	}
	defer ps2.Close()

	sseResp, err := http.Post(ps2.BaseURL()+"/v1/chat/completions", "application/json", strings.NewReader(`{"model":"gpt-5.4","stream":true}`))
	if err != nil {
		t.Fatal(err)
	}
	sseBody, _ := io.ReadAll(sseResp.Body)
	_ = sseResp.Body.Close()
	if !sawIncludeUsage {
		t.Fatalf("expected proxy to inject stream_options.include_usage")
	}
	if sseResp.Header.Get("X-Tapwall-Spent-Before-USD") == "" || sseResp.Header.Get("X-Tapwall-Spent-USD") != "" {
		t.Fatalf("expected X-Tapwall-Spent-Before-USD on SSE, got headers=%v", sseResp.Header)
	}
	if !strings.Contains(string(sseBody), "tapwall_error") {
		t.Fatalf("expected mid-stream tapwall_error abort, got %q", sseBody)
	}
}

func TestHTTPProxy_RejectsOver16MiBBodyAndNoNewlineSSE(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/big-sse" {
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			chunk := bytes.Repeat([]byte("X"), 1024*1024)
			for i := 0; i < 17; i++ {
				_, _ = w.Write(chunk) // 17 MiB with zero newlines
			}
			return
		}
		_, _ = w.Write([]byte("ok"))
	}))
	defer up.Close()

	p, w, _, path := newTestPipeline(t, firewall.ModeWarn, false)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ps, err := StartProxy(ctx, ProxyConfig{ListenAddr: "127.0.0.1:0", Upstream: up.URL}, p)
	if err != nil {
		t.Fatal(err)
	}
	defer ps.Close()

	// 1. Oversized request body -> 413.
	oversized := bytes.NewReader(bytes.Repeat([]byte("A"), maxProxyBodyBytes+64))
	resp, err := http.Post(ps.BaseURL()+"/upload", "application/octet-stream", oversized)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for >16MiB body, got %d", resp.StatusCode)
	}

	// 2. >16 MiB SSE stream with zero newlines -> bounded, rejected with 502, AND recorded in cassette.
	sseBig, err := http.Get(ps.BaseURL() + "/big-sse")
	if err != nil {
		t.Fatal(err)
	}
	_ = sseBig.Body.Close()
	if sseBig.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected 502 for >16MiB no-newline SSE, got %d", sseBig.StatusCode)
	}

	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	r, err := cassette.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	var bigSSEReqID uint64
	var recorded502 bool
	_ = r.Iter(func(rec *cassette.Record) error {
		if rec.Op == cassette.OpHTTPReq && strings.Contains(string(rec.Meta), `"/big-sse"`) {
			bigSSEReqID = rec.EventID
		}
		if rec.Op == cassette.OpHTTPResp && rec.ParentID == bigSSEReqID && bigSSEReqID != 0 {
			s := string(rec.Payload)
			if strings.HasPrefix(s, "HTTP/1.1 502 Bad Gateway\r\n") && strings.Contains(s, "exceeds 16 MiB limit") {
				recorded502 = true
			}
		}
		return nil
	})
	if !recorded502 {
		t.Fatalf("expected generated 502 HTTP_RESP for /big-sse to be recorded in cassette")
	}
}

func TestRecordStream_RawBinaryFrames(t *testing.T) {
	p, w, _, path := newTestPipeline(t, firewall.ModeWarn, false)
	var raw bytes.Buffer
	for seq := uint32(1); seq <= 3; seq++ {
		frame := make([]byte, 10)
		frame[0], frame[1] = 0xAA, 0x55
		binary.LittleEndian.PutUint16(frame[2:4], 2)
		binary.LittleEndian.PutUint32(frame[4:8], seq)
		frame[8], frame[9] = 0x00, byte(seq)
		raw.Write(frame)
	}

	if err := RecordStream(context.Background(), &raw, nil, cassette.SourceRawPipe, detector.FormatUnknown, p, 10*time.Millisecond); err != nil {
		t.Fatalf("RecordStream: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	r, err := cassette.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if r.Count() != 3 {
		t.Fatalf("expected 3 binary records, got %d", r.Count())
	}
	rec, err := r.ReadAtSeq(2)
	if err != nil || rec.Op != cassette.OpBinFrame {
		t.Fatalf("expected OpBinFrame at seq 2, got %+v (%v)", rec, err)
	}
}

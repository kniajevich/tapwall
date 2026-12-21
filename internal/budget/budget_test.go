package budget

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
)

func TestPricingAndUsageExtraction(t *testing.T) {
	rAstra, fb := LookupRate("gpt-6.3-astra", 0, 0)
	if fb || rAstra.InputNanoPerTok != 8000 || rAstra.OutputNanoPerTok != 40000 {
		t.Fatalf("unexpected gpt-6.3-astra rate: %+v fb=%v", rAstra, fb)
	}
	rLuna, fb := LookupRate("gpt-6-luna", 0, 0)
	if fb || rLuna.InputNanoPerTok != 100 || rLuna.OutputNanoPerTok != 500 {
		t.Fatalf("unexpected gpt-6-luna rate: %+v fb=%v", rLuna, fb)
	}
	rMythos, fb := LookupRate("claude-mythos-5-2", 0, 0)
	if fb || rMythos.InputNanoPerTok != 8000 || rMythos.OutputNanoPerTok != 40000 || rMythos.CachedNanoPerTok != 200 {
		t.Fatalf("unexpected claude-mythos-5-2 rate: %+v fb=%v", rMythos, fb)
	}
	rGem, fb := LookupRate("gemini-4-carbon", 0, 0)
	if fb || rGem.InputNanoPerTok != 4000 || rGem.OutputNanoPerTok != 20000 {
		t.Fatalf("unexpected gemini-4-carbon rate: %+v fb=%v", rGem, fb)
	}
	rc, fb := LookupRate("claude-sonnet-5-5-20260928", 0, 0)
	if fb || rc.InputNanoPerTok != 2000 || rc.OutputNanoPerTok != 10000 {
		t.Fatalf("unexpected claude-sonnet-5-5 rate: %+v fb=%v", rc, fb)
	}
	rCustom, fb := LookupRate("local-llama", 0.5, 1.5)
	if fb || rCustom.InputNanoPerTok != 500 || rCustom.OutputNanoPerTok != 1500 {
		t.Fatalf("unexpected custom rate: %+v fb=%v", rCustom, fb)
	}
	_, fbUnknown := LookupRate("brand-new-model-2099", 0, 0)
	if !fbUnknown {
		t.Fatalf("expected fallback=true for unknown model")
	}

	// OpenAI SSE usage.
	sse := []byte("data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\ndata: {\"usage\":{\"prompt_tokens\":100,\"completion_tokens\":50,\"prompt_tokens_details\":{\"cached_tokens\":20}}}\n\ndata: [DONE]\n\n")
	in, out, cached, ok := ExtractUsageFromBody(sse)
	if !ok || in != 100 || out != 50 || cached != 20 {
		t.Fatalf("OpenAI SSE usage mismatch: in=%d out=%d cached=%d ok=%v", in, out, cached, ok)
	}

	// Anthropic SSE split usage (message_start + message_delta).
	anthSSE := []byte("event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":200}}}\n\nevent: message_delta\ndata: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":80}}\n\n")
	in, out, _, ok = ExtractUsageFromBody(anthSSE)
	if !ok || in != 200 || out != 80 {
		t.Fatalf("Anthropic SSE usage mismatch: in=%d out=%d ok=%v", in, out, ok)
	}

	// Gemini JSON + SSE usageMetadata (including thoughtsTokenCount & cachedContentTokenCount).
	gemJSON := []byte(`{"candidates":[],"usageMetadata":{"promptTokenCount":300,"candidatesTokenCount":70,"thoughtsTokenCount":30,"cachedContentTokenCount":50}}`)
	in, out, cached, ok = ExtractUsageFromBody(gemJSON)
	if !ok || in != 300 || out != 100 || cached != 50 {
		t.Fatalf("Gemini JSON usageMetadata mismatch: in=%d out=%d cached=%d ok=%v", in, out, cached, ok)
	}
	gemSSE := []byte("data: {\"usageMetadata\":{\"promptTokenCount\":120,\"candidatesTokenCount\":40}}\n\n")
	in, out, _, ok = ExtractUsageFromBody(gemSSE)
	if !ok || in != 120 || out != 40 {
		t.Fatalf("Gemini SSE usageMetadata mismatch: in=%d out=%d ok=%v", in, out, ok)
	}
}

func TestLimiter_SpendCapWarnFallbackAndMidStream(t *testing.T) {
	var warnBuf bytes.Buffer
	// Cap = $0.01 (10_000_000 nanoUSD).
	lim := NewLimiter(Config{CapUSD: 0.01, WarnOut: &warnBuf})

	// Unknown model warns once and records in FallbackModels.
	unkReq := []byte(`{"model":"mystery-v9","messages":[{"role":"user","content":"hi"}]}`)
	rUnk1, err := lim.CheckRequest(unkReq)
	if err != nil {
		t.Fatalf("unknown CheckRequest 1: %v", err)
	}
	lim.Release(rUnk1)
	rUnk2, err := lim.CheckRequest(unkReq)
	if err != nil {
		t.Fatalf("unknown CheckRequest 2: %v", err)
	}
	lim.Release(rUnk2)
	if strings.Count(warnBuf.String(), "unknown model") != 1 {
		t.Fatalf("expected exactly 1 fallback warning, got: %q", warnBuf.String())
	}
	if st := lim.Status(); len(st.FallbackModels) != 1 || st.FallbackModels[0] != "mystery-v9" {
		t.Fatalf("unexpected FallbackModels: %+v", st.FallbackModels)
	}

	req := []byte(`{"model":"gpt-5.4","messages":[{"role":"user","content":"hello"}]}`)
	res, err := lim.CheckRequest(req)
	if err != nil {
		t.Fatalf("CheckRequest 1 failed: %v", err)
	}
	// Commit 1000 input ($0.0025) + 400 output ($0.0060) = $0.0085 (85% of $0.01 -> triggers 80% warn).
	lim.Commit(res, []byte(`{"usage":{"prompt_tokens":1000,"completion_tokens":400}}`))
	if !strings.Contains(warnBuf.String(), "80%+") {
		t.Fatalf("expected 80%% warning, got %q", warnBuf.String())
	}

	// Mid-stream SSE check: remaining budget is $0.0015; 2000 bytes (~500 output tokens * 15000 = $0.0075) must trip!
	res2, err := lim.CheckRequest(req)
	if err != nil {
		t.Fatalf("CheckRequest 2 failed: %v", err)
	}
	if !lim.CheckStreamDelta(&res2, 2000) {
		t.Fatalf("expected CheckStreamDelta to trip mid-stream")
	}
	lim.Release(res2)
	if st := lim.Status(); st.ReservedNano != 0 {
		t.Fatalf("expected ReservedNano=0 after Release, got %d", st.ReservedNano)
	}

	// Subsequent request must be blocked immediately.
	if _, err := lim.CheckRequest(req); !errors.Is(err, ErrBudgetExceeded) {
		t.Fatalf("expected ErrBudgetExceeded, got %v", err)
	}
}

func TestLimiter_ConcurrentSSEReservationAndMaxTokens(t *testing.T) {
	// 1. Concurrent SSE streams must share accumulated output reserve.
	// Cap = $0.01; gpt-5.4 output = 15,000 nano/tok -> 400 bytes = 100 tok = $0.0015; 2000 bytes = $0.0075.
	lim := NewLimiter(Config{CapUSD: 0.01})
	req := []byte(`{"model":"gpt-5.4","stream":true}`)
	resA, err := lim.CheckRequest(req)
	if err != nil {
		t.Fatal(err)
	}
	resB, err := lim.CheckRequest(req)
	if err != nil {
		t.Fatal(err)
	}
	// Stream A streams 1600 bytes ($0.0060) -> fits alone.
	if lim.CheckStreamDelta(&resA, 1600) {
		t.Fatalf("stream A alone should fit")
	}
	// Stream B streams 1600 bytes ($0.0060) -> combined $0.0120 > $0.01 -> MUST trip!
	if !lim.CheckStreamDelta(&resB, 1600) {
		t.Fatalf("expected combined concurrent SSE streams to trip cap")
	}
	lim.Commit(resA, []byte(`{"usage":{"prompt_tokens":10,"completion_tokens":400}}`))
	lim.Commit(resB, []byte(`{"usage":{"prompt_tokens":10,"completion_tokens":400}}`))
	if st := lim.Status(); st.ReservedNano != 0 {
		t.Fatalf("expected ReservedNano=0 after Commit, got %d", st.ReservedNano)
	}

	// 2. Concurrent requests specifying max_tokens reserve worst-case output pre-flight.
	lim2 := NewLimiter(Config{CapUSD: 0.01})
	maxTokReq := []byte(`{"model":"gpt-5.4","max_tokens":400}`) // 400 * $15/1M = $0.0060 worst case
	r1, err := lim2.CheckRequest(maxTokReq)
	if err != nil {
		t.Fatalf("first max_tokens request should fit: %v", err)
	}
	// Second parallel request would project $0.0120 > $0.01 -> blocked pre-flight!
	if _, err := lim2.CheckRequest(maxTokReq); !errors.Is(err, ErrBudgetExceeded) {
		t.Fatalf("expected second parallel max_tokens request to be blocked pre-flight, got %v", err)
	}
	lim2.Release(r1)
}

func TestLimiter_MaxCallsAndConcurrency(t *testing.T) {
	lim := NewLimiter(Config{MaxCalls: 3})
	for i := 0; i < 3; i++ {
		if err := lim.CheckNonHTTPCall(); err != nil {
			t.Fatalf("call %d unexpected error: %v", i, err)
		}
	}
	if err := lim.CheckNonHTTPCall(); !errors.Is(err, ErrBudgetExceeded) {
		t.Fatalf("expected ErrBudgetExceeded on 4th call, got %v", err)
	}

	// Concurrent CheckRequest + Commit / Release smoke test.
	lim2 := NewLimiter(Config{CapUSD: 100.0})
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			body := []byte(fmt.Sprintf(`{"model":"gpt-6-luna","q":%d}`, id))
			for i := 0; i < 25; i++ {
				res, err := lim2.CheckRequest(body)
				if err != nil {
					return
				}
				if i%5 == 0 {
					lim2.Release(res)
				} else {
					lim2.Commit(res, []byte(`{"usage":{"prompt_tokens":10,"completion_tokens":10}}`))
				}
			}
		}(g)
	}
	wg.Wait()
	if st := lim2.Status(); st.Calls != 200 || st.SpentNano <= 0 || st.ReservedNano != 0 {
		t.Fatalf("unexpected concurrent status: %+v", st)
	}
}

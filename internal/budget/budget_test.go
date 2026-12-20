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
	rAstra := LookupRate("gpt-6.3-astra", 0, 0)
	if rAstra.InputNanoPerTok != 8000 || rAstra.OutputNanoPerTok != 40000 {
		t.Fatalf("unexpected gpt-6.3-astra rate: %+v", rAstra)
	}
	rLuna := LookupRate("gpt-6-luna", 0, 0)
	if rLuna.InputNanoPerTok != 100 || rLuna.OutputNanoPerTok != 500 {
		t.Fatalf("unexpected gpt-6-luna rate: %+v", rLuna)
	}
	rMythos := LookupRate("claude-mythos-5-2", 0, 0)
	if rMythos.InputNanoPerTok != 8000 || rMythos.OutputNanoPerTok != 40000 || rMythos.CachedNanoPerTok != 200 {
		t.Fatalf("unexpected claude-mythos-5-2 rate: %+v", rMythos)
	}
	rGem := LookupRate("gemini-4-carbon", 0, 0)
	if rGem.InputNanoPerTok != 4000 || rGem.OutputNanoPerTok != 20000 {
		t.Fatalf("unexpected gemini-4-carbon rate: %+v", rGem)
	}
	rc := LookupRate("claude-sonnet-5-5-20260928", 0, 0)
	if rc.InputNanoPerTok != 2000 || rc.OutputNanoPerTok != 10000 {
		t.Fatalf("unexpected claude-sonnet-5-5 rate: %+v", rc)
	}
	rCustom := LookupRate("local-llama", 0.5, 1.5)
	if rCustom.InputNanoPerTok != 500 || rCustom.OutputNanoPerTok != 1500 {
		t.Fatalf("unexpected custom rate: %+v", rCustom)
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
}

func TestLimiter_SpendCapWarnTripAndMidStream(t *testing.T) {
	var warnBuf bytes.Buffer
	// Cap = $0.01 (10_000_000 nanoUSD).
	lim := NewLimiter(Config{CapUSD: 0.01, WarnOut: &warnBuf})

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
	if !lim.CheckStreamDelta(res2, 2000) {
		t.Fatalf("expected CheckStreamDelta to trip mid-stream")
	}

	// Subsequent request must be blocked immediately.
	if _, err := lim.CheckRequest(req); !errors.Is(err, ErrBudgetExceeded) {
		t.Fatalf("expected ErrBudgetExceeded, got %v", err)
	}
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
	if st := lim2.Status(); st.Calls != 200 || st.SpentNano <= 0 {
		t.Fatalf("unexpected concurrent status: %+v", st)
	}
}

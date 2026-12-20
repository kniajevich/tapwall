package engine

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kniajevich/tapwall/internal/cassette"
	"github.com/kniajevich/tapwall/internal/firewall"
)

func TestHelperProcess(t *testing.T) {
	if os.Getenv("GO_WANT_HELPER_PROCESS") != "1" {
		return
	}
	switch os.Getenv("TAPWALL_E2E_MODE") {
	case "http_agent":
		base := os.Getenv("TAPWALL_PROXY_URL")
		for _, q := range []string{"one", "two"} {
			resp, err := http.Post(base+"/ask", "application/json", strings.NewReader(fmt.Sprintf(`{"q":%q}`, q)))
			if err != nil {
				fmt.Fprintf(os.Stderr, "post err: %v\n", err)
				os.Exit(1)
			}
			b, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			fmt.Fprintln(os.Stdout, strings.TrimSpace(string(b)))
		}
		os.Exit(0)
	case "http_agent_changed":
		base := os.Getenv("TAPWALL_PROXY_URL")
		// Different body than recorded "one"/"two" -> must fail under default exact mode.
		resp, err := http.Post(base+"/ask", "application/json", strings.NewReader(`{"q":"unexpected"}`))
		if err != nil {
			os.Exit(1)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNotImplemented {
			fmt.Fprintf(os.Stderr, "expected 501 miss, got %d\n", resp.StatusCode)
			os.Exit(1)
		}
		os.Exit(0)
	case "http_agent_ts":
		base := os.Getenv("TAPWALL_PROXY_URL")
		resp, err := http.Post(base+"/ask", "application/json", strings.NewReader(`{"q":"one","ts":999999}`))
		if err != nil {
			os.Exit(1)
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		fmt.Fprintf(os.Stdout, "%d:%s\n", resp.StatusCode, strings.TrimSpace(string(b)))
		os.Exit(0)
	case "mcp_server":
		sc := bufio.NewScanner(os.Stdin)
		for sc.Scan() {
			line := sc.Bytes()
			var req map[string]any
			if err := json.Unmarshal(line, &req); err != nil {
				continue
			}
			method, _ := req["method"].(string)
			id, hasID := req["id"]
			if !hasID || id == nil {
				continue // notification
			}
			switch method {
			case "initialize":
				resp, _ := json.Marshal(map[string]any{
					"jsonrpc": "2.0",
					"id":      id,
					"result":  map[string]any{"protocolVersion": "2024-11-05", "serverInfo": map[string]string{"name": "demo-mcp"}},
				})
				fmt.Fprintln(os.Stdout, string(resp))
			case "tools/call":
				resp, _ := json.Marshal(map[string]any{
					"jsonrpc": "2.0",
					"id":      id,
					"result":  map[string]any{"content": []map[string]string{{"type": "text", "text": "real-tool-output"}}},
				})
				fmt.Fprintln(os.Stdout, string(resp))
			}
		}
		os.Exit(0)
	case "stdio_a":
		fmt.Fprintln(os.Stdout, `{"step":1}`)
		fmt.Fprint(os.Stderr, "\x1b[2K\rspinner\r")
		fmt.Fprintln(os.Stdout, `{"step":2,"val":"alpha"}`)
		os.Exit(0)
	case "stdio_b":
		fmt.Fprintln(os.Stdout, `{"step":1}`)
		fmt.Fprintln(os.Stdout, `{"step":2,"val":"beta"}`)
		os.Exit(0)
	case "stdio_inserted":
		fmt.Fprintln(os.Stdout, `{"step":1}`)
		fmt.Fprintln(os.Stdout, `{"step":"extra_inserted"}`)
		fmt.Fprintln(os.Stdout, `{"step":2,"val":"alpha"}`)
		os.Exit(0)
	default:
		os.Exit(2)
	}
}

func TestE2E_RecordAndOfflineMockReplay(t *testing.T) {
	var upCalls int
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upCalls++
		var req struct {
			Q string `json:"q"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"answer":"upstream-%s","hit":%d}`, req.Q, upCalls)
	}))

	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cassettePath := filepath.Join(t.TempDir(), "agent.twc")

	// 1. Live record run against upstream.
	var recOut bytes.Buffer
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	code, err := RunRecord(ctx, RecordOptions{
		OutputPath: cassettePath,
		ListenAddr: "127.0.0.1:0",
		Upstream:   up.URL,
		FWMode:     firewall.ModeWarn,
		Args:       []string{exe, "-test.run=^TestHelperProcess$"},
		Env:        []string{"GO_WANT_HELPER_PROCESS=1", "TAPWALL_E2E_MODE=http_agent"},
		Stdout:     &recOut,
		Stderr:     io.Discard,
		WarnOut:    io.Discard,
	})
	if err != nil || code != 0 {
		t.Fatalf("RunRecord failed: code=%d err=%v", code, err)
	}
	if upCalls != 2 {
		t.Fatalf("expected 2 upstream hits, got %d", upCalls)
	}

	// Shut down upstream completely before mock replay!
	up.Close()

	// 2. Offline mock replay (default exact): identical bodies succeed.
	var mockOut bytes.Buffer
	code, err = RunReplay(ctx, ReplayOptions{
		CassettePath: cassettePath,
		Mode:         ModeMock,
		ListenAddr:   "127.0.0.1:0",
		Args:         []string{exe, "-test.run=^TestHelperProcess$"},
		Env:          []string{"GO_WANT_HELPER_PROCESS=1", "TAPWALL_E2E_MODE=http_agent"},
		Stdout:       &mockOut,
		Stderr:       io.Discard,
		WarnOut:      io.Discard,
	})
	if err != nil || code != 0 {
		t.Fatalf("RunReplay mock failed: code=%d err=%v", code, err)
	}
	if recOut.String() != mockOut.String() {
		t.Fatalf("mock output diverged:\nrecord: %s\nmock:   %s", recOut.String(), mockOut.String())
	}

	// 3. Default exact mode MUST reject changed request body instead of silently falling back.
	code, err = RunReplay(ctx, ReplayOptions{
		CassettePath: cassettePath,
		Mode:         ModeMock,
		ListenAddr:   "127.0.0.1:0",
		Args:         []string{exe, "-test.run=^TestHelperProcess$"},
		Env:          []string{"GO_WANT_HELPER_PROCESS=1", "TAPWALL_E2E_MODE=http_agent_changed"},
		Stdout:       io.Discard,
		Stderr:       io.Discard,
		WarnOut:      io.Discard,
	})
	if err != nil || code != 0 {
		t.Fatalf("expected 501 miss under strict exact default, code=%d err=%v", code, err)
	}

	// 4. Normalized mode ignores volatile "ts" key while still rejecting unrelated "q".
	var normOut bytes.Buffer
	code, err = RunReplay(ctx, ReplayOptions{
		CassettePath: cassettePath,
		Mode:         ModeMock,
		MockMatch:    MockMatchNormalized,
		ListenAddr:   "127.0.0.1:0",
		Args:         []string{exe, "-test.run=^TestHelperProcess$"},
		Env:          []string{"GO_WANT_HELPER_PROCESS=1", "TAPWALL_E2E_MODE=http_agent_ts"},
		Stdout:       &normOut,
		Stderr:       io.Discard,
		WarnOut:      io.Discard,
	})
	if err != nil || code != 0 || !strings.Contains(normOut.String(), `200:{"answer":"upstream-one"`) {
		t.Fatalf("normalized mock match failed: code=%d err=%v out=%q", code, err, normOut.String())
	}
}

func TestE2E_MCPRecordAndStdioMockReplay(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	mcpCassette := filepath.Join(t.TempDir(), "mcp.twc")

	// 1. Record a real MCP stdio session.
	recInput := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"clientInfo":{"name":"cursor"}}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"a.txt"}}}`,
	}, "\n") + "\n"

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var recOut bytes.Buffer
	code, err := RunRecord(ctx, RecordOptions{
		OutputPath: mcpCassette,
		FWMode:     firewall.ModeWarn,
		Args:       []string{exe, "-test.run=^TestHelperProcess$"},
		Env:        []string{"GO_WANT_HELPER_PROCESS=1", "TAPWALL_E2E_MODE=mcp_server"},
		Stdin:      strings.NewReader(recInput),
		Stdout:     &recOut,
		Stderr:     io.Discard,
		WarnOut:    io.Discard,
	})
	if err != nil || code != 0 {
		t.Fatalf("MCP RunRecord failed: code=%d err=%v", code, err)
	}
	if !strings.Contains(recOut.String(), "real-tool-output") {
		t.Fatalf("unexpected MCP record stdout: %q", recOut.String())
	}

	// 2. Offline stdio mock replay with DIFFERENT JSON-RPC request IDs (101, 102) and an unmatched call (103).
	mockInput := strings.Join([]string{
		`{"jsonrpc":"2.0","id":101,"method":"initialize","params":{"clientInfo":{"name":"cursor"}}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":102,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"a.txt"}}}`,
		`{"jsonrpc":"2.0","id":103,"method":"tools/call","params":{"name":"drop_db"}}`,
	}, "\n") + "\n"

	var mockOut bytes.Buffer
	code, err = RunReplay(ctx, ReplayOptions{
		CassettePath: mcpCassette,
		Mode:         ModeMock,
		Stdin:        strings.NewReader(mockInput),
		Stdout:       &mockOut,
		Stderr:       io.Discard,
		WarnOut:      io.Discard,
	})
	if err != nil || code != 0 {
		t.Fatalf("MCP RunReplay mock failed: code=%d err=%v", code, err)
	}

	lines := strings.Split(strings.TrimSpace(mockOut.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 JSON-RPC responses (notification skipped), got %d: %q", len(lines), mockOut.String())
	}
	if !strings.Contains(lines[0], `"id":101`) || !strings.Contains(lines[0], "demo-mcp") {
		t.Fatalf("unexpected initialize mock response: %s", lines[0])
	}
	if !strings.Contains(lines[1], `"id":102`) || !strings.Contains(lines[1], "real-tool-output") {
		t.Fatalf("unexpected tools/call mock response: %s", lines[1])
	}
	if !strings.Contains(lines[2], `"id":103`) || !strings.Contains(lines[2], `-32001`) {
		t.Fatalf("expected -32001 JSON-RPC miss for drop_db, got: %s", lines[2])
	}
}

func TestE2E_StrictReplayDiffAndInspect(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	pathA := filepath.Join(dir, "a.twc")
	pathB := filepath.Join(dir, "b.twc")
	pathIns := filepath.Join(dir, "ins.twc")

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var outA bytes.Buffer
	if code, err := RunRecord(ctx, RecordOptions{
		OutputPath: pathA,
		FWMode:     firewall.ModeWarn,
		Args:       []string{exe, "-test.run=^TestHelperProcess$"},
		Env:        []string{"GO_WANT_HELPER_PROCESS=1", "TAPWALL_E2E_MODE=stdio_a"},
		Stdout:     &outA,
		Stderr:     io.Discard,
	}); err != nil || code != 0 {
		t.Fatalf("record A failed: code=%d err=%v", code, err)
	}

	if code, err := RunRecord(ctx, RecordOptions{
		OutputPath: pathB,
		FWMode:     firewall.ModeWarn,
		Args:       []string{exe, "-test.run=^TestHelperProcess$"},
		Env:        []string{"GO_WANT_HELPER_PROCESS=1", "TAPWALL_E2E_MODE=stdio_b"},
		Stdout:     io.Discard,
		Stderr:     io.Discard,
	}); err != nil || code != 0 {
		t.Fatalf("record B failed: code=%d err=%v", code, err)
	}

	if code, err := RunRecord(ctx, RecordOptions{
		OutputPath: pathIns,
		FWMode:     firewall.ModeWarn,
		Args:       []string{exe, "-test.run=^TestHelperProcess$"},
		Env:        []string{"GO_WANT_HELPER_PROCESS=1", "TAPWALL_E2E_MODE=stdio_inserted"},
		Stdout:     io.Discard,
		Stderr:     io.Discard,
	}); err != nil || code != 0 {
		t.Fatalf("record Ins failed: code=%d err=%v", code, err)
	}

	// Strict replay reproduces exact stdout bytes.
	var strictOut bytes.Buffer
	if code, err := RunReplay(ctx, ReplayOptions{
		CassettePath: pathA,
		Mode:         ModeStrict,
		Stdout:       &strictOut,
		Stderr:       io.Discard,
	}); err != nil || code != 0 {
		t.Fatalf("strict replay failed: code=%d err=%v", code, err)
	}
	if strictOut.String() != outA.String() {
		t.Fatalf("strict replay mismatch: got %q want %q", strictOut.String(), outA.String())
	}

	// Self diff is identical.
	same, err := RunDiff(pathA, pathA, DiffOptions{IgnoreNoise: true})
	if err != nil || !same.Identical {
		t.Fatalf("self diff expected identical, got %+v err=%v", same, err)
	}

	// Diff A vs B ignores spinner noise and isolates step 2 change.
	diffRes, err := RunDiff(pathA, pathB, DiffOptions{IgnoreNoise: true})
	if err != nil {
		t.Fatalf("RunDiff: %v", err)
	}
	if diffRes.Identical || diffRes.ComparedA != 2 || diffRes.ComparedB != 2 || len(diffRes.Diffs) != 1 {
		t.Fatalf("unexpected diff result: %+v", diffRes)
	}
	d := diffRes.Diffs[0]
	if d.Kind != "changed" || d.SeqB != 2 || (d.SeqA < 2 || d.SeqA > 4) ||
		!strings.Contains(d.PreviewA, "alpha") || !strings.Contains(d.PreviewB, "beta") {
		t.Fatalf("unexpected diff step: %+v", d)
	}

	// LCS diff: inserting a step in the middle must produce ONLY 1 only_in_b (no cascade).
	insDiff, err := RunDiff(pathA, pathIns, DiffOptions{IgnoreNoise: true})
	if err != nil {
		t.Fatalf("RunDiff insertion: %v", err)
	}
	if len(insDiff.Diffs) != 1 || insDiff.Diffs[0].Kind != "only_in_b" || !strings.Contains(insDiff.Diffs[0].PreviewB, "extra_inserted") {
		t.Fatalf("expected single non-cascading only_in_b diff, got %+v", insDiff.Diffs)
	}

	// Inspect JSON output.
	var inspBuf bytes.Buffer
	if err := RunInspect(pathA, &inspBuf, true); err != nil {
		t.Fatalf("RunInspect json: %v", err)
	}
	var parsed InspectOutput
	if err := json.Unmarshal(inspBuf.Bytes(), &parsed); err != nil || parsed.Version != "1.0" || parsed.Records < 3 || int(parsed.Records) != len(parsed.Timeline) {
		t.Fatalf("invalid inspect json: err=%v out=%s", err, inspBuf.String())
	}
}

func TestRunDiff_LargeHirschbergOver4MProduct(t *testing.T) {
	const n = 2500 // 2500 * 2501 = 6,252,500 > 4M cells
	mkRec := func(seq uint64, s string) *cassette.Record {
		p := []byte(s)
		return &cassette.Record{
			RecordHeader: cassette.RecordHeader{
				Seq:         seq,
				Source:      cassette.SourceStdout,
				Op:          cassette.OpIOChunk,
				PayloadLen:  uint32(len(p)),
				PayloadHash: sha256.Sum256(p),
			},
			Payload: p,
		}
	}

	recA := make([]*cassette.Record, 0, n)
	recB := make([]*cassette.Record, 0, n+1)
	for i := 0; i < n; i++ {
		s := fmt.Sprintf("item-%d", i)
		if i == 0 {
			recA = append(recA, mkRec(uint64(i+1), "start-A"))
			recB = append(recB, mkRec(uint64(i+1), "start-B"))
			continue
		}
		if i == n-1 {
			recA = append(recA, mkRec(uint64(i+1), "end-A"))
			recB = append(recB, mkRec(uint64(len(recB)+1), "end-B"))
			continue
		}
		recA = append(recA, mkRec(uint64(i+1), s))
		if i == n/2 {
			recB = append(recB, mkRec(uint64(len(recB)+1), "inserted-middle"))
		}
		recB = append(recB, mkRec(uint64(len(recB)+1), s))
	}

	diffs := computeDiffLCS(recA, recB, false)
	if len(diffs) != 3 {
		t.Fatalf("expected exactly 3 isolated diffs (start, middle insert, end), got %d: %+v", len(diffs), diffs)
	}
	if diffs[0].Kind != "changed" || diffs[1].Kind != "only_in_b" || diffs[2].Kind != "changed" {
		t.Fatalf("unexpected diff kinds: %+v", diffs)
	}
}

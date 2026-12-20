package engine

import (
	"bytes"
	"context"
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
	case "stdio_a":
		fmt.Fprintln(os.Stdout, `{"step":1}`)
		fmt.Fprint(os.Stderr, "\x1b[2K\rspinner\r")
		fmt.Fprintln(os.Stdout, `{"step":2,"val":"alpha"}`)
		os.Exit(0)
	case "stdio_b":
		fmt.Fprintln(os.Stdout, `{"step":1}`)
		fmt.Fprintln(os.Stdout, `{"step":2,"val":"beta"}`)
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

	// 2. Offline mock replay: local agent code executes, HTTP served from cassette.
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
}

func TestE2E_StrictReplayDiffAndInspect(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	pathA := filepath.Join(dir, "a.twc")
	pathB := filepath.Join(dir, "b.twc")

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

	// Diff A vs B ignores spinner noise (stdout vs stderr pipe flush order may place noise at seq 2..4).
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

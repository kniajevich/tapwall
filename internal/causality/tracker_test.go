package causality

import (
	"sync"
	"testing"

	"github.com/kniajevich/tapwall/internal/cassette"
)

func TestTracker_NoiseDoesNotBreakCausality(t *testing.T) {
	tr := NewTracker()

	// 1. Stdin prompt.
	p1 := tr.AssignParent(cassette.SourceStdin, cassette.OpIOChunk, 0, false, nil, []byte("run task\n"))
	if p1 != 0 {
		t.Fatalf("stdin should have parent 0, got %d", p1)
	}
	tr.ObserveRecorded(101, cassette.SourceStdin, cassette.OpIOChunk, false, nil, []byte("run task\n"))

	// 2. ANSI spinner noise on stdout must point to 101 AND must not replace active root.
	p2 := tr.AssignParent(cassette.SourceStdout, cassette.OpIOChunk, 0, true, nil, []byte("\x1b[2K\rworking\r"))
	if p2 != 101 {
		t.Fatalf("noise parent expected 101, got %d", p2)
	}
	tr.ObserveRecorded(102, cassette.SourceStdout, cassette.OpIOChunk, true, nil, []byte("\x1b[2K\rworking\r"))

	// 3. Real stdout after noise must still point to 101.
	p3 := tr.AssignParent(cassette.SourceStdout, cassette.OpIOChunk, 0, false, nil, []byte("done\n"))
	if p3 != 101 {
		t.Fatalf("stdout after noise expected parent 101, got %d", p3)
	}
	tr.ObserveRecorded(103, cassette.SourceStdout, cassette.OpIOChunk, false, nil, []byte("done\n"))
}

func TestTracker_ProcessAndHTTPCausality(t *testing.T) {
	tr := NewTracker()

	// Stdin (201) -> HTTP_REQ (202) -> HTTP_RESP (203) -> Stdout (204).
	tr.ObserveRecorded(201, cassette.SourceStdin, cassette.OpIOChunk, false, nil, []byte("ask\n"))

	reqParent := tr.AssignParent(cassette.SourceHTTPClient, cassette.OpHTTPReq, 0, false, nil, []byte("POST /v1"))
	if reqParent != 201 {
		t.Fatalf("HTTP_REQ parent expected 201, got %d", reqParent)
	}
	tr.ObserveRecorded(202, cassette.SourceHTTPClient, cassette.OpHTTPReq, false, nil, []byte("POST /v1"))

	respParent := tr.AssignParent(cassette.SourceHTTPUpstream, cassette.OpHTTPResp, 202, false, nil, []byte("HTTP/1.1 200 OK"))
	if respParent != 202 {
		t.Fatalf("HTTP_RESP explicit parent expected 202, got %d", respParent)
	}
	tr.ObserveRecorded(203, cassette.SourceHTTPUpstream, cassette.OpHTTPResp, false, nil, []byte("HTTP/1.1 200 OK"))

	outParent := tr.AssignParent(cassette.SourceStdout, cassette.OpIOChunk, 0, false, nil, []byte("answer\n"))
	if outParent != 203 {
		t.Fatalf("stdout after HTTP_RESP expected parent 203, got %d", outParent)
	}
}

func TestTracker_JSONCorrelationAndConcurrency(t *testing.T) {
	tr := NewTracker()

	// Out-of-order JSON-RPC responses must correlate by "id" even across interleaved requests.
	reqA := []byte(`{"jsonrpc":"2.0","id":7,"method":"search"}`)
	reqB := []byte(`{"jsonrpc":"2.0","id":8,"method":"fetch"}`)
	respA := []byte(`{"jsonrpc":"2.0","id":7,"result":"ok"}`)

	tr.ObserveRecorded(301, cassette.SourceStdin, cassette.OpJSONLMsg, false, nil, reqA)
	tr.ObserveRecorded(302, cassette.SourceStdin, cassette.OpJSONLMsg, false, nil, reqB)

	gotParent := tr.AssignParent(cassette.SourceStdout, cassette.OpJSONLMsg, 0, false, nil, respA)
	if gotParent != 301 {
		t.Fatalf("JSON-RPC response for id=7 expected parent 301, got %d", gotParent)
	}

	// Concurrent safety smoke test.
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id uint64) {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				_ = tr.AssignParent(cassette.SourceStdout, cassette.OpJSONLMsg, 0, false, nil, reqA)
				tr.ObserveRecorded(1000+id*100+uint64(i), cassette.SourceStdout, cassette.OpJSONLMsg, false, nil, reqB)
			}
		}(uint64(g))
	}
	wg.Wait()
}

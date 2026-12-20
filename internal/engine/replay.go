package engine

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/kniajevich/tapwall/internal/cassette"
)

const maxReplayBodyBytes = 16 * 1024 * 1024

type ReplayMode uint8

const (
	ModeStrict ReplayMode = iota
	ModeMock
)

func ParseReplayMode(s string) (ReplayMode, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "strict":
		return ModeStrict, nil
	case "mock":
		return ModeMock, nil
	default:
		return ModeStrict, fmt.Errorf("invalid replay mode %q (expected strict|mock)", s)
	}
}

type MissPolicy uint8

const (
	MissFail MissPolicy = iota
	MissPassthrough
)

func ParseMissPolicy(s string) (MissPolicy, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "fail":
		return MissFail, nil
	case "passthrough":
		return MissPassthrough, nil
	default:
		return MissFail, fmt.Errorf("invalid --on-miss policy %q (expected fail|passthrough)", s)
	}
}

type MockMatchPolicy uint8

const (
	MockMatchExact MockMatchPolicy = iota
	MockMatchNormalized
	MockMatchMethodPath
)

func ParseMockMatchPolicy(s string) (MockMatchPolicy, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "exact", "strict":
		return MockMatchExact, nil
	case "normalized":
		return MockMatchNormalized, nil
	case "method-path", "fuzzy":
		return MockMatchMethodPath, nil
	default:
		return MockMatchExact, fmt.Errorf("invalid --mock-match policy %q (expected exact|normalized|method-path)", s)
	}
}

type ReplayOptions struct {
	CassettePath string
	Mode         ReplayMode
	ListenAddr   string
	Upstream     string
	OnMiss       MissPolicy
	MockMatch    MockMatchPolicy
	StdioRPC     bool
	Speed        float64
	Args         []string
	Env          []string
	Stdin        io.Reader
	Stdout       io.Writer
	Stderr       io.Writer
	WarnOut      io.Writer
	OnProxyReady func(baseURL string)
}

func RunReplay(ctx context.Context, opts ReplayOptions) (int, error) {
	if opts.CassettePath == "" {
		return 2, fmt.Errorf("replay: cassette path is required")
	}

	r, rep, err := cassette.OpenRecover(opts.CassettePath)
	if err != nil {
		return 1, err
	}
	defer r.Close()

	if rep.Recovered && opts.WarnOut != nil {
		_, _ = fmt.Fprintf(opts.WarnOut, "[tapwall] recovered %d records from unsealed cassette (truncated %d trailing bytes)\n", rep.ValidRecords, rep.TruncatedBytes)
	}

	if opts.Mode == ModeStrict {
		return runStrictReplay(ctx, r, opts)
	}
	return runMockReplay(ctx, r, opts)
}

func runStrictReplay(ctx context.Context, r *cassette.Reader, opts ReplayOptions) (int, error) {
	var prevTs uint64
	err := r.Iter(func(rec *cassette.Record) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if opts.Speed > 0 && prevTs > 0 && rec.TsMonoNs > prevTs {
			delta := time.Duration(float64(rec.TsMonoNs-prevTs) / opts.Speed)
			timer := time.NewTimer(delta)
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-timer.C:
			}
		}
		prevTs = rec.TsMonoNs

		switch rec.Source {
		case cassette.SourceStdout, cassette.SourceRawPipe:
			if opts.Stdout != nil && len(rec.Payload) > 0 && rec.Op != cassette.OpFWAlert {
				_, _ = opts.Stdout.Write(rec.Payload)
			}
		case cassette.SourceStderr:
			if opts.Stderr != nil && len(rec.Payload) > 0 && rec.Op != cassette.OpFWAlert {
				_, _ = opts.Stderr.Write(rec.Payload)
			}
		}
		return nil
	})
	if err != nil {
		return 1, err
	}
	return 0, nil
}

type mockEntry struct {
	method   string
	path     string
	query    string
	reqHash  [32]byte
	normHash [32]byte
	rawResp  []byte
	used     bool
}

type mockStore struct {
	mu          sync.Mutex
	matchPolicy MockMatchPolicy
	entries     []*mockEntry
	passthrough http.Handler
	warnOut     io.Writer
}

func buildMockStore(r *cassette.Reader, opts ReplayOptions) (*mockStore, error) {
	reqs := make(map[uint64]*cassette.Record)
	var entries []*mockEntry

	err := r.Iter(func(rec *cassette.Record) error {
		switch rec.Op {
		case cassette.OpHTTPReq:
			reqs[rec.EventID] = rec
		case cassette.OpHTTPResp:
			reqRec, ok := reqs[rec.ParentID]
			if !ok {
				return nil
			}
			method, path, query, reqBody := parseRecordedHTTPReq(reqRec)
			entries = append(entries, &mockEntry{
				method:   method,
				path:     path,
				query:    query,
				reqHash:  sha256.Sum256(reqBody),
				normHash: normalizedBodyHash(reqBody),
				rawResp:  rec.Payload,
			})
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	var pt http.Handler
	if opts.OnMiss == MissPassthrough && opts.Upstream != "" {
		u, err := url.Parse(opts.Upstream)
		if err != nil || u.Scheme == "" || u.Host == "" {
			return nil, fmt.Errorf("invalid upstream URL %q", opts.Upstream)
		}
		pt = httputil.NewSingleHostReverseProxy(u)
	}

	return &mockStore{
		matchPolicy: opts.MockMatch,
		entries:     entries,
		passthrough: pt,
		warnOut:     opts.WarnOut,
	}, nil
}

func parseRecordedHTTPReq(rec *cassette.Record) (method, path, query string, body []byte) {
	var m struct {
		HTTPMethod string `json:"http_method"`
		HTTPPath   string `json:"http_path"`
		HTTPQuery  string `json:"http_query"`
	}
	if len(rec.Meta) > 0 {
		_ = json.Unmarshal(rec.Meta, &m)
	}
	method = m.HTTPMethod
	path = m.HTTPPath
	query = m.HTTPQuery

	if idx := bytes.Index(rec.Payload, []byte("\r\n\r\n")); idx >= 0 {
		if method == "" || path == "" {
			if nl := bytes.Index(rec.Payload, []byte("\r\n")); nl > 0 {
				parts := strings.SplitN(string(rec.Payload[:nl]), " ", 3)
				if len(parts) >= 2 {
					method = parts[0]
					uri := parts[1]
					if q := strings.IndexByte(uri, '?'); q >= 0 {
						path = uri[:q]
						query = uri[q+1:]
					} else {
						path = uri
					}
				}
			}
		}
		body = rec.Payload[idx+4:]
	} else {
		body = rec.Payload
	}
	return method, path, query, body
}

var mockVolatileKeys = map[string]struct{}{
	"ts":              {},
	"timestamp":       {},
	"time":            {},
	"created_at":      {},
	"nonce":           {},
	"req_id":          {},
	"request_id":      {},
	"trace_id":        {},
	"idempotency_key": {},
}

func normalizedBodyHash(body []byte) [32]byte {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) > 0 && len(trimmed) <= 256*1024 && (trimmed[0] == '{' || trimmed[0] == '[') {
		var v any
		if err := json.Unmarshal(trimmed, &v); err == nil {
			stripMockVolatile(v, 0)
			if canon, err := json.Marshal(v); err == nil {
				return sha256.Sum256(canon)
			}
		}
	}
	return sha256.Sum256(trimmed)
}

func stripMockVolatile(v any, depth int) {
	if depth > 5 || v == nil {
		return
	}
	switch t := v.(type) {
	case map[string]any:
		for k := range t {
			if _, drop := mockVolatileKeys[strings.ToLower(k)]; drop {
				delete(t, k)
				continue
			}
			stripMockVolatile(t[k], depth+1)
		}
	case []any:
		for _, item := range t {
			stripMockVolatile(item, depth+1)
		}
	}
}

func (ms *mockStore) match(method, path, query string, body []byte) (*mockEntry, bool) {
	hash := sha256.Sum256(body)
	var normHash [32]byte
	if ms.matchPolicy != MockMatchExact {
		normHash = normalizedBodyHash(body)
	}

	ms.mu.Lock()
	defer ms.mu.Unlock()

	// 1. Exact match on method + path + query + raw body SHA-256.
	for _, e := range ms.entries {
		if !e.used && e.method == method && e.path == path && e.query == query && e.reqHash == hash {
			e.used = true
			return e, true
		}
	}
	if ms.matchPolicy == MockMatchExact {
		return nil, false
	}

	// 2. Normalized JSON body match (volatile timestamp/nonce keys stripped).
	for _, e := range ms.entries {
		if !e.used && e.method == method && e.path == path && e.query == query && e.normHash == normHash {
			e.used = true
			return e, true
		}
	}
	if ms.matchPolicy == MockMatchNormalized {
		return nil, false
	}

	// 3. Explicit opt-in fallback FIFO match on method + path.
	for _, e := range ms.entries {
		if !e.used && e.method == method && e.path == path {
			e.used = true
			return e, true
		}
	}
	return nil, false
}

func (ms *mockStore) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	reqBody, err := io.ReadAll(io.LimitReader(r.Body, maxReplayBodyBytes+1))
	if err != nil {
		http.Error(w, "tapwall replay: failed reading request body", http.StatusBadRequest)
		return
	}
	_ = r.Body.Close()
	if len(reqBody) > maxReplayBodyBytes {
		http.Error(w, "tapwall replay: request body exceeds 16 MiB limit", http.StatusRequestEntityTooLarge)
		return
	}

	entry, ok := ms.match(r.Method, r.URL.Path, r.URL.RawQuery, reqBody)
	if !ok {
		if ms.passthrough != nil {
			r.Body = io.NopCloser(bytes.NewReader(reqBody))
			ms.passthrough.ServeHTTP(w, r)
			return
		}
		if ms.warnOut != nil {
			_, _ = fmt.Fprintf(ms.warnOut, "[tapwall:replay] MISS %s %s\n", r.Method, r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotImplemented)
		_ = json.NewEncoder(w).Encode(map[string]string{
			"error": fmt.Sprintf("tapwall replay: no matching cassette entry for %s %s", r.Method, r.URL.Path),
		})
		return
	}

	resp, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(entry.rawResp)), nil)
	if err != nil {
		http.Error(w, "tapwall replay: corrupt recorded HTTP response", http.StatusInternalServerError)
		return
	}
	defer resp.Body.Close()

	for k, vals := range resp.Header {
		if strings.EqualFold(k, "Content-Length") || strings.EqualFold(k, "Transfer-Encoding") {
			continue
		}
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.Header().Set("X-Tapwall-Replay", "mock")
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

func runMockReplay(ctx context.Context, r *cassette.Reader, opts ReplayOptions) (int, error) {
	if opts.StdioRPC || (len(opts.Args) == 0 && opts.ListenAddr == "") {
		rpcStore, err := buildStdioRPCStore(r, opts)
		if err != nil {
			return 1, err
		}
		if len(rpcStore.entries) > 0 || opts.StdioRPC {
			return runStdioRPCMock(ctx, rpcStore, opts)
		}
	}

	store, err := buildMockStore(r, opts)
	if err != nil {
		return 1, err
	}

	listenAddr := opts.ListenAddr
	if listenAddr == "" && len(store.entries) > 0 {
		listenAddr = "127.0.0.1:8787"
	}

	var (
		srv     *http.Server
		baseURL string
	)
	if listenAddr != "" {
		ln, err := net.Listen("tcp", listenAddr)
		if err != nil {
			return 1, fmt.Errorf("listen %q: %w", listenAddr, err)
		}
		baseURL = "http://" + ln.Addr().String()
		srv = &http.Server{Handler: store}
		go func() {
			err := srv.Serve(ln)
			if err != nil && !errors.Is(err, http.ErrServerClosed) && opts.WarnOut != nil {
				_, _ = fmt.Fprintf(opts.WarnOut, "[tapwall:replay] server error: %v\n", err)
			}
		}()
		defer func() {
			shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			_ = srv.Shutdown(shutCtx)
		}()
		if opts.OnProxyReady != nil {
			opts.OnProxyReady(baseURL)
		}
	}

	if len(opts.Args) == 0 {
		if srv == nil {
			return 2, fmt.Errorf("replay --mode mock: specify a command after --, --listen, or --stdio-rpc")
		}
		<-ctx.Done()
		return 0, nil
	}

	cmd := exec.CommandContext(ctx, opts.Args[0], opts.Args[1:]...)
	cmd.Env = append(os.Environ(), opts.Env...)
	if baseURL != "" {
		cmd.Env = append(cmd.Env, "TAPWALL_PROXY_URL="+baseURL)
	}
	cmd.Stdin = opts.Stdin
	cmd.Stdout = opts.Stdout
	cmd.Stderr = opts.Stderr

	if err := cmd.Run(); err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return exitErr.ExitCode(), nil
		}
		return 1, err
	}
	return 0, nil
}

package engine

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"

	"github.com/kniajevich/tapwall/internal/cassette"
	"github.com/kniajevich/tapwall/internal/detector"
)

type rpcMockEntry struct {
	method          string
	exactParamsHash [32]byte
	normParamsHash  [32]byte
	rawResp         []byte
	used            bool
}

type stdioRPCStore struct {
	mu          sync.Mutex
	matchPolicy MockMatchPolicy
	entries     []*rpcMockEntry
	warnOut     io.Writer
}

type recordedRPCReq struct {
	method string
	idKey  string
	params any
}

func buildStdioRPCStore(r *cassette.Reader, opts ReplayOptions) (*stdioRPCStore, error) {
	reqByEventID := make(map[uint64]recordedRPCReq)
	reqByIDKey := make(map[string]recordedRPCReq)
	var entries []*rpcMockEntry

	err := r.Iter(func(rec *cassette.Record) error {
		if rec.Op != cassette.OpJSONLMsg {
			return nil
		}
		obj, err := decodeJSONMap(bytes.TrimSpace(rec.Payload))
		if err != nil || obj == nil {
			return nil
		}

		switch rec.Source {
		case cassette.SourceStdin:
			method, _ := obj["method"].(string)
			idVal, hasID := obj["id"]
			if method == "" || !hasID || idVal == nil {
				return nil
			}
			idKey := canonicalIDKey(idVal)
			req := recordedRPCReq{
				method: method,
				idKey:  idKey,
				params: obj["params"],
			}
			reqByEventID[rec.EventID] = req
			reqByIDKey[idKey] = req

		case cassette.SourceStdout:
			idVal, hasID := obj["id"]
			if !hasID || idVal == nil {
				return nil
			}
			_, hasResult := obj["result"]
			_, hasErr := obj["error"]
			if !hasResult && !hasErr {
				return nil
			}
			req, ok := reqByEventID[rec.ParentID]
			if !ok {
				req, ok = reqByIDKey[canonicalIDKey(idVal)]
			}
			if !ok {
				return nil
			}
			entries = append(entries, &rpcMockEntry{
				method:          req.method,
				exactParamsHash: hashRPCParams(req.params, false),
				normParamsHash:  hashRPCParams(req.params, true),
				rawResp:         bytes.TrimSpace(rec.Payload),
			})
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	return &stdioRPCStore{
		matchPolicy: opts.MockMatch,
		entries:     entries,
		warnOut:     opts.WarnOut,
	}, nil
}

func (s *stdioRPCStore) matchAndRespond(rawReq []byte) ([]byte, bool) {
	trimmed := bytes.TrimSpace(rawReq)
	if len(trimmed) == 0 {
		return nil, false
	}
	obj, err := decodeJSONMap(trimmed)
	if err != nil || obj == nil {
		return nil, false
	}

	method, _ := obj["method"].(string)
	reqID, hasID := obj["id"]
	if !hasID || reqID == nil {
		// JSON-RPC 2.0 notification expects no response.
		return nil, false
	}

	params := obj["params"]
	exactH := hashRPCParams(params, false)
	var normH [32]byte
	if s.matchPolicy != MockMatchExact {
		normH = hashRPCParams(params, true)
	}

	var matched *rpcMockEntry
	s.mu.Lock()
	for _, e := range s.entries {
		if !e.used && e.method == method && e.exactParamsHash == exactH {
			e.used = true
			matched = e
			break
		}
	}
	if matched == nil && s.matchPolicy != MockMatchExact {
		for _, e := range s.entries {
			if !e.used && e.method == method && e.normParamsHash == normH {
				e.used = true
				matched = e
				break
			}
		}
	}
	if matched == nil && s.matchPolicy == MockMatchMethodPath {
		for _, e := range s.entries {
			if !e.used && e.method == method {
				e.used = true
				matched = e
				break
			}
		}
	}
	s.mu.Unlock()

	if matched == nil {
		if s.warnOut != nil {
			_, _ = fmt.Fprintf(s.warnOut, "[tapwall:replay] MCP/RPC MISS method=%s\n", method)
		}
		errResp, _ := json.Marshal(map[string]any{
			"jsonrpc": "2.0",
			"id":      reqID,
			"error": map[string]any{
				"code":    -32001,
				"message": fmt.Sprintf("tapwall replay: no matching cassette entry for %s", method),
			},
		})
		return append(errResp, '\n'), true
	}

	respObj, err := decodeJSONMap(matched.rawResp)
	if err != nil || respObj == nil {
		return append(append([]byte(nil), matched.rawResp...), '\n'), true
	}
	respObj["id"] = reqID
	out, err := json.Marshal(respObj)
	if err != nil {
		return append(append([]byte(nil), matched.rawResp...), '\n'), true
	}
	return append(out, '\n'), true
}

type rpcReadMsg struct {
	data []byte
	err  error
}

func runStdioRPCMock(ctx context.Context, store *stdioRPCStore, opts ReplayOptions) (int, error) {
	if opts.Stdin == nil {
		return 2, fmt.Errorf("replay --mode mock --stdio-rpc: stdin is nil")
	}

	framer := detector.NewStreamFramer(detector.FormatJSONL)
	ch := make(chan rpcReadMsg, 8)
	go func() {
		buf := make([]byte, 32*1024)
		for {
			n, err := opts.Stdin.Read(buf)
			var chunk []byte
			if n > 0 {
				chunk = make([]byte, n)
				copy(chunk, buf[:n])
			}
			select {
			case ch <- rpcReadMsg{data: chunk, err: err}:
			case <-ctx.Done():
				return
			}
			if err != nil {
				return
			}
		}
	}()

	handleFrames := func(frames []detector.Frame) error {
		for _, fr := range frames {
			if resp, ok := store.matchAndRespond(fr.Payload); ok && opts.Stdout != nil {
				if _, err := opts.Stdout.Write(resp); err != nil {
					return err
				}
			}
		}
		return nil
	}

	for {
		select {
		case <-ctx.Done():
			_ = handleFrames(framer.Flush())
			return 0, nil
		case msg := <-ch:
			if len(msg.data) > 0 {
				if err := handleFrames(framer.Push(msg.data)); err != nil {
					return 1, err
				}
			}
			if msg.err != nil {
				if err := handleFrames(framer.Flush()); err != nil {
					return 1, err
				}
				if errors.Is(msg.err, io.EOF) {
					return 0, nil
				}
				return 1, msg.err
			}
		}
	}
}

func decodeJSONMap(raw []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil {
		return nil, err
	}
	return obj, nil
}

func canonicalIDKey(v any) string {
	switch val := v.(type) {
	case json.Number:
		return val.String()
	case string:
		return val
	default:
		return fmt.Sprintf("%v", val)
	}
}

func hashRPCParams(params any, normalize bool) [32]byte {
	if params == nil {
		if normalize {
			return sha256.Sum256([]byte("{}"))
		}
		return sha256.Sum256([]byte("null"))
	}
	b, err := json.Marshal(params)
	if err != nil {
		return sha256.Sum256(nil)
	}
	if !normalize {
		return sha256.Sum256(b)
	}
	var clone any
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	if err := dec.Decode(&clone); err != nil {
		return sha256.Sum256(b)
	}
	stripMockVolatile(clone, 0)
	canon, err := json.Marshal(clone)
	if err != nil {
		return sha256.Sum256(b)
	}
	return sha256.Sum256(canon)
}

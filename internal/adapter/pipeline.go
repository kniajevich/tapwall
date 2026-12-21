package adapter

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"github.com/kniajevich/tapwall/internal/budget"
	"github.com/kniajevich/tapwall/internal/cassette"
	"github.com/kniajevich/tapwall/internal/causality"
	"github.com/kniajevich/tapwall/internal/detector"
	"github.com/kniajevich/tapwall/internal/firewall"
)

var ErrBlockedByFirewall = errors.New("adapter: blocked by tapwall firewall")

type Pipeline struct {
	Writer    *cassette.Writer
	Causality *causality.Tracker
	Firewall  *firewall.Engine
	Budget    *budget.Limiter
	WarnOut   io.Writer

	warnMu sync.Mutex
	memSeq atomic.Uint64
}

type ProcessResult struct {
	Info     cassette.RecordInfo
	Blocked  bool
	Decision firewall.Decision
	IsNoise  bool
}

func (p *Pipeline) ProcessFrame(source, op uint16, explicitParent uint64, format detector.Format, meta, payload []byte, noise *detector.NoiseTracker) (ProcessResult, error) {
	now := time.Now()
	isNoise := false
	if noise != nil {
		isNoise = noise.IsNoise(format, op, payload, now)
	}

	parentID := uint64(0)
	if p.Causality != nil {
		parentID = p.Causality.AssignParent(source, op, explicitParent, isNoise, meta, payload)
	}

	var dec firewall.Decision
	if p.Firewall != nil {
		dec = p.Firewall.Evaluate(firewall.EventContext{
			Source:  source,
			Op:      op,
			IsNoise: isNoise,
			Meta:    meta,
			Payload: payload,
			Now:     now,
		})
	}

	if p.Budget != nil && p.Budget.MaxCalls() > 0 && !isNoise &&
		source != cassette.SourceHTTPClient && source != cassette.SourceHTTPUpstream &&
		shouldCountNonHTTPCall(source, op, payload) {
		if err := p.Budget.CheckNonHTTPCall(); err != nil {
			dec.Action = firewall.ActionBlock
			dec.Flags |= cassette.FlagFWBlock
			dec.Findings = append(dec.Findings, firewall.Finding{
				Rule:   "FW_BUDGET",
				Reason: err.Error(),
			})
		}
	}

	return p.recordWithDecision(source, op, parentID, isNoise, format, meta, payload, dec)
}

// shouldCountNonHTTPCall counts only recognizable requests/invocations:
// JSON-RPC requests (method + id), binary frames, or explicit stdin prompts.
func shouldCountNonHTTPCall(source, op uint16, payload []byte) bool {
	if source == cassette.SourceStderr || op == cassette.OpFWAlert {
		return false
	}
	if op == cassette.OpJSONLMsg {
		trimmed := bytes.TrimSpace(payload)
		if len(trimmed) > 0 && len(trimmed) <= 256*1024 && trimmed[0] == '{' {
			var msg struct {
				Method string `json:"method"`
				ID     any    `json:"id"`
			}
			if err := json.Unmarshal(trimmed, &msg); err == nil {
				return msg.Method != "" && msg.ID != nil
			}
		}
		return false
	}
	if op == cassette.OpBinFrame {
		return source == cassette.SourceStdin || source == cassette.SourceRawPipe
	}
	return source == cassette.SourceStdin
}

// RecordDecision writes an already-evaluated event and emits its firewall alerts.
func (p *Pipeline) RecordDecision(source, op uint16, explicitParent uint64, format detector.Format, meta, payload []byte, dec firewall.Decision) (ProcessResult, error) {
	parentID := uint64(0)
	if p.Causality != nil {
		parentID = p.Causality.AssignParent(source, op, explicitParent, false, meta, payload)
	}
	return p.recordWithDecision(source, op, parentID, false, format, meta, payload, dec)
}

func (p *Pipeline) recordWithDecision(source, op uint16, parentID uint64, isNoise bool, format detector.Format, meta, payload []byte, dec firewall.Decision) (ProcessResult, error) {
	flags := (format.AdapterID() << cassette.AdapterShift) | dec.Flags
	if isNoise {
		flags |= cassette.FlagNoise
	}
	if source == cassette.SourceStdout || source == cassette.SourceStderr || op == cassette.OpHTTPResp {
		flags |= cassette.FlagDirOut
	}

	storedPayload := payload
	if dec.Redacted != nil {
		storedPayload = dec.Redacted
	}

	var info cassette.RecordInfo
	if p.Writer != nil {
		var err error
		info, err = p.Writer.Append(cassette.EventInput{
			Flags:    flags,
			ParentID: parentID,
			Source:   source,
			Op:       op,
			Meta:     meta,
			Payload:  storedPayload,
		})
		if err != nil {
			return ProcessResult{}, err
		}
	} else {
		seq := p.memSeq.Add(1)
		info = cassette.RecordInfo{Seq: seq, EventID: seq}
	}

	if p.Causality != nil && dec.Action != firewall.ActionBlock {
		p.Causality.ObserveRecorded(info.EventID, source, op, isNoise, meta, storedPayload)
	}

	if len(dec.Findings) > 0 {
		p.emitAlerts(info, dec)
	}

	return ProcessResult{
		Info:     info,
		Blocked:  dec.Action == firewall.ActionBlock,
		Decision: dec,
		IsNoise:  isNoise,
	}, nil
}

func (p *Pipeline) emitAlerts(parentInfo cassette.RecordInfo, dec firewall.Decision) {
	verb := "WARN"
	if dec.Action == firewall.ActionBlock {
		verb = "BLOCK"
	}
	if p.WarnOut != nil {
		p.warnMu.Lock()
		for _, f := range dec.Findings {
			if f.Match != "" {
				_, _ = fmt.Fprintf(p.WarnOut, "[tapwall:%s] %s at seq=%d: %s (%s)\n", verb, f.Rule, parentInfo.Seq, f.Reason, f.Match)
			} else {
				_, _ = fmt.Fprintf(p.WarnOut, "[tapwall:%s] %s at seq=%d: %s\n", verb, f.Rule, parentInfo.Seq, f.Reason)
			}
		}
		p.warnMu.Unlock()
	}

	if p.Writer == nil {
		return
	}
	alertPayload, err := json.Marshal(struct {
		Action   string             `json:"action"`
		Seq      uint64             `json:"target_seq"`
		Findings []firewall.Finding `json:"findings"`
	}{
		Action:   verb,
		Seq:      parentInfo.Seq,
		Findings: dec.Findings,
	})
	if err == nil {
		_, _ = p.Writer.Append(cassette.EventInput{
			Flags:    dec.Flags,
			ParentID: parentInfo.EventID,
			Source:   cassette.SourceRawPipe,
			Op:       cassette.OpFWAlert,
			Payload:  alertPayload,
		})
	}
}

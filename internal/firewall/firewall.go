package firewall

import (
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/kniajevich/tapwall/internal/cassette"
)

type Mode uint8

const (
	ModeOff Mode = iota
	ModeWarn
	ModeBlock
)

func ParseMode(s string) (Mode, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "warn":
		return ModeWarn, nil
	case "off", "none", "disable":
		return ModeOff, nil
	case "block", "enforce":
		return ModeBlock, nil
	default:
		return ModeWarn, fmt.Errorf("invalid firewall mode %q (expected off|warn|block)", s)
	}
}

func (m Mode) String() string {
	switch m {
	case ModeOff:
		return "off"
	case ModeBlock:
		return "block"
	default:
		return "warn"
	}
}

type Action uint8

const (
	ActionAllow Action = iota
	ActionWarn
	ActionBlock
)

type Finding struct {
	Rule   string `json:"rule"`
	Reason string `json:"reason"`
	Match  string `json:"match,omitempty"`
}

type EventContext struct {
	Source  uint16
	Op      uint16
	IsNoise bool
	Meta    []byte
	Payload []byte
	Now     time.Time
}

type Decision struct {
	Action   Action
	Flags    uint32
	Findings []Finding
	Redacted []byte
}

type Config struct {
	Mode   Mode
	Redact bool
}

type Engine struct {
	mu    sync.Mutex
	cfg   Config
	loop  loopGuard
	drift driftGuard
}

func NewEngine(cfg Config) *Engine {
	return &Engine{
		cfg:   cfg,
		drift: newDriftGuard(),
	}
}

func (e *Engine) Mode() Mode {
	return e.cfg.Mode
}

// EvaluateStateless runs only stateless content checks (FW_SECRET, FW_DANGER)
// without mutating loop/drift sliding state. Safe for per-chunk SSE inspection.
func (e *Engine) EvaluateStateless(ctx EventContext) Decision {
	if e.cfg.Mode == ModeOff || ctx.IsNoise {
		return Decision{Action: ActionAllow}
	}
	var d Decision
	if sf, redacted := evalSecrets(ctx.Payload, e.cfg.Redact); len(sf) > 0 {
		d.Findings = append(d.Findings, sf...)
		d.Flags |= cassette.FlagSecretFound
		if redacted != nil {
			d.Redacted = redacted
			d.Flags |= cassette.FlagRedacted
		}
	}
	if dangerFindings := evalDanger(ctx.Source, ctx.Op, ctx.Payload); len(dangerFindings) > 0 {
		d.Findings = append(d.Findings, dangerFindings...)
	}
	if len(d.Findings) == 0 {
		d.Action = ActionAllow
		return d
	}
	if e.cfg.Mode == ModeBlock {
		d.Action = ActionBlock
		d.Flags |= cassette.FlagFWBlock
	} else {
		d.Action = ActionWarn
		d.Flags |= cassette.FlagFWWarn
	}
	return d
}

func (e *Engine) Evaluate(ctx EventContext) Decision {
	if e.cfg.Mode == ModeOff || ctx.IsNoise {
		return Decision{Action: ActionAllow}
	}
	now := ctx.Now
	if now.IsZero() {
		now = time.Now()
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	var d Decision

	// 1. Secret & token leak guard (+ optional redaction).
	if sf, redacted := evalSecrets(ctx.Payload, e.cfg.Redact); len(sf) > 0 {
		d.Findings = append(d.Findings, sf...)
		d.Flags |= cassette.FlagSecretFound
		if redacted != nil {
			d.Redacted = redacted
			d.Flags |= cassette.FlagRedacted
		}
	}

	// 2. Runaway loop / error-retry storm guard.
	if lf, ok := e.loop.check(ctx.Source, ctx.Op, ctx.Payload, now); ok {
		d.Findings = append(d.Findings, lf)
	}

	// 3. Payload size & JSON schema drift guard.
	if df, ok := e.drift.check(ctx.Source, ctx.Op, ctx.Payload); ok {
		d.Findings = append(d.Findings, df)
	}

	// 4. Destructive command guard.
	if dangerFindings := evalDanger(ctx.Source, ctx.Op, ctx.Payload); len(dangerFindings) > 0 {
		d.Findings = append(d.Findings, dangerFindings...)
	}

	if len(d.Findings) == 0 {
		d.Action = ActionAllow
		return d
	}

	if e.cfg.Mode == ModeBlock {
		d.Action = ActionBlock
		d.Flags |= cassette.FlagFWBlock
	} else {
		d.Action = ActionWarn
		d.Flags |= cassette.FlagFWWarn
	}
	return d
}

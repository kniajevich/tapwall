package budget

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
)

const NanoPerDollar int64 = 1_000_000_000

var ErrBudgetExceeded = errors.New("budget: spend cap or call limit exceeded")

type ModelRate struct {
	Name              string
	InputNanoPerTok   int64
	OutputNanoPerTok  int64
	CachedNanoPerTok  int64
}

// Built-in 2026 pricing registry ($ per 1M tokens -> 1 USD/1M = 1,000 nanoUSD/token).
// Ordered from most specific prefix to least specific.
var builtinRates = []ModelRate{
	// OpenAI GPT-5 / GPT-4.1 / GPT-4o / o-series
	{Name: "gpt-5.5-pro", InputNanoPerTok: 5000, OutputNanoPerTok: 30000, CachedNanoPerTok: 500},
	{Name: "gpt-5.5", InputNanoPerTok: 5000, OutputNanoPerTok: 30000, CachedNanoPerTok: 500},
	{Name: "gpt-5.4", InputNanoPerTok: 2500, OutputNanoPerTok: 15000, CachedNanoPerTok: 250},
	{Name: "gpt-5.1", InputNanoPerTok: 1250, OutputNanoPerTok: 10000, CachedNanoPerTok: 125},
	{Name: "gpt-5-nano", InputNanoPerTok: 50, OutputNanoPerTok: 400, CachedNanoPerTok: 5},
	{Name: "gpt-5-mini", InputNanoPerTok: 250, OutputNanoPerTok: 2000, CachedNanoPerTok: 25},
	{Name: "gpt-5", InputNanoPerTok: 1250, OutputNanoPerTok: 10000, CachedNanoPerTok: 125},
	{Name: "gpt-4.1-nano", InputNanoPerTok: 100, OutputNanoPerTok: 400, CachedNanoPerTok: 25},
	{Name: "gpt-4.1-mini", InputNanoPerTok: 400, OutputNanoPerTok: 1600, CachedNanoPerTok: 100},
	{Name: "gpt-4.1", InputNanoPerTok: 2000, OutputNanoPerTok: 8000, CachedNanoPerTok: 500},
	{Name: "gpt-4o-mini", InputNanoPerTok: 150, OutputNanoPerTok: 600, CachedNanoPerTok: 75},
	{Name: "gpt-4o", InputNanoPerTok: 2500, OutputNanoPerTok: 10000, CachedNanoPerTok: 1250},
	{Name: "o3-pro", InputNanoPerTok: 20000, OutputNanoPerTok: 80000, CachedNanoPerTok: 5000},
	{Name: "o3-mini", InputNanoPerTok: 1100, OutputNanoPerTok: 4400, CachedNanoPerTok: 550},
	{Name: "o4-mini", InputNanoPerTok: 1100, OutputNanoPerTok: 4400, CachedNanoPerTok: 275},
	{Name: "o3", InputNanoPerTok: 2000, OutputNanoPerTok: 8000, CachedNanoPerTok: 500},
	// Anthropic Claude
	{Name: "claude-fable-5-2", InputNanoPerTok: 8000, OutputNanoPerTok: 40000, CachedNanoPerTok: 200},
	{Name: "claude-fable-5", InputNanoPerTok: 10000, OutputNanoPerTok: 50000, CachedNanoPerTok: 250},
	{Name: "claude-opus-5-5", InputNanoPerTok: 4000, OutputNanoPerTok: 20000, CachedNanoPerTok: 200},
	{Name: "claude-opus-5", InputNanoPerTok: 5000, OutputNanoPerTok: 25000, CachedNanoPerTok: 500},
	{Name: "claude-opus-4", InputNanoPerTok: 15000, OutputNanoPerTok: 75000, CachedNanoPerTok: 1500},
	{Name: "claude-sonnet-5", InputNanoPerTok: 2000, OutputNanoPerTok: 10000, CachedNanoPerTok: 100},
	{Name: "claude-sonnet-4", InputNanoPerTok: 3000, OutputNanoPerTok: 15000, CachedNanoPerTok: 300},
	{Name: "claude-haiku-5", InputNanoPerTok: 100, OutputNanoPerTok: 500, CachedNanoPerTok: 10},
	{Name: "claude-haiku-4", InputNanoPerTok: 1000, OutputNanoPerTok: 5000, CachedNanoPerTok: 100},
	{Name: "claude-3-5-haiku", InputNanoPerTok: 800, OutputNanoPerTok: 4000, CachedNanoPerTok: 80},
	// Google Gemini & DeepSeek
	{Name: "gemini-2.5-flash", InputNanoPerTok: 150, OutputNanoPerTok: 600, CachedNanoPerTok: 38},
	{Name: "gemini-2.5-pro", InputNanoPerTok: 1250, OutputNanoPerTok: 10000, CachedNanoPerTok: 312},
	{Name: "deepseek-reasoner", InputNanoPerTok: 550, OutputNanoPerTok: 2190, CachedNanoPerTok: 140},
	{Name: "deepseek-chat", InputNanoPerTok: 270, OutputNanoPerTok: 1100, CachedNanoPerTok: 70},
}

var defaultFallbackRate = ModelRate{
	Name:             "fallback",
	InputNanoPerTok:  2500,
	OutputNanoPerTok: 10000,
	CachedNanoPerTok: 250,
}

func LookupRate(model string, overrideInUSD, overrideOutUSD float64) ModelRate {
	if overrideInUSD > 0 || overrideOutUSD > 0 {
		inNano := int64(overrideInUSD * 1000)
		outNano := int64(overrideOutUSD * 1000)
		if inNano <= 0 {
			inNano = defaultFallbackRate.InputNanoPerTok
		}
		if outNano <= 0 {
			outNano = defaultFallbackRate.OutputNanoPerTok
		}
		return ModelRate{
			Name:             "custom",
			InputNanoPerTok:  inNano,
			OutputNanoPerTok: outNano,
			CachedNanoPerTok: inNano / 10,
		}
	}
	m := strings.ToLower(strings.TrimSpace(model))
	if m != "" {
		for _, r := range builtinRates {
			if strings.Contains(m, r.Name) {
				return r
			}
		}
	}
	return defaultFallbackRate
}

type Config struct {
	CapUSD      float64
	MaxCalls    uint64
	PriceInUSD  float64
	PriceOutUSD float64
	WarnOut     io.Writer
}

type Status struct {
	Calls      uint64
	SpentNano  int64
	CapNano    int64
	MaxCalls   uint64
	Tripped    bool
	TripReason string
}

func (s Status) SpentUSD() float64 {
	return float64(s.SpentNano) / float64(NanoPerDollar)
}

func (s Status) CapUSD() float64 {
	return float64(s.CapNano) / float64(NanoPerDollar)
}

type Reservation struct {
	active      bool
	model       string
	rate        ModelRate
	estInTokens int64
	estInNano   int64
}

type Limiter struct {
	mu           sync.Mutex
	cfg          Config
	capNano      int64
	spentNano    int64
	reservedNano int64
	calls        uint64
	warned80     bool
	tripped      bool
	tripReason   string
}

func NewLimiter(cfg Config) *Limiter {
	var capNano int64
	if cfg.CapUSD > 0 {
		capNano = int64(cfg.CapUSD * float64(NanoPerDollar))
	}
	return &Limiter{
		cfg:     cfg,
		capNano: capNano,
	}
}

func (l *Limiter) Enabled() bool {
	return l != nil && (l.capNano > 0 || l.cfg.MaxCalls > 0)
}

func (l *Limiter) MaxCalls() uint64 {
	if l == nil {
		return 0
	}
	return l.cfg.MaxCalls
}

func (l *Limiter) Status() Status {
	l.mu.Lock()
	defer l.mu.Unlock()
	return Status{
		Calls:      l.calls,
		SpentNano:  l.spentNano,
		CapNano:    l.capNano,
		MaxCalls:   l.cfg.MaxCalls,
		Tripped:    l.tripped,
		TripReason: l.tripReason,
	}
}

func (l *Limiter) CheckNonHTTPCall() error {
	if l == nil || l.cfg.MaxCalls == 0 {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.tripped {
		return fmt.Errorf("%w: %s", ErrBudgetExceeded, l.tripReason)
	}
	if l.calls >= l.cfg.MaxCalls {
		l.tripped = true
		l.tripReason = fmt.Sprintf("max calls limit reached (%d/%d)", l.calls, l.cfg.MaxCalls)
		return fmt.Errorf("%w: %s", ErrBudgetExceeded, l.tripReason)
	}
	l.calls++
	return nil
}

func (l *Limiter) CheckRequest(reqBody []byte) (Reservation, error) {
	if l == nil {
		return Reservation{}, nil
	}
	model := ExtractModelFromRequest(reqBody)
	rate := LookupRate(model, l.cfg.PriceInUSD, l.cfg.PriceOutUSD)
	estInTokens := int64(len(reqBody)) / 4
	if len(reqBody) > 0 && estInTokens < 1 {
		estInTokens = 1
	}
	estInNano := estInTokens * rate.InputNanoPerTok

	l.mu.Lock()
	defer l.mu.Unlock()

	if l.tripped {
		return Reservation{}, fmt.Errorf("%w: %s", ErrBudgetExceeded, l.tripReason)
	}
	if l.cfg.MaxCalls > 0 && l.calls >= l.cfg.MaxCalls {
		l.tripped = true
		l.tripReason = fmt.Sprintf("max calls limit reached (%d/%d)", l.calls, l.cfg.MaxCalls)
		l.warnLocked("[tapwall:BUDGET] STOP-COCK TRIPPED: %s\n", l.tripReason)
		return Reservation{}, fmt.Errorf("%w: %s", ErrBudgetExceeded, l.tripReason)
	}
	if l.capNano > 0 {
		if l.spentNano >= l.capNano || (l.spentNano+l.reservedNano+estInNano > l.capNano) {
			l.tripped = true
			l.tripReason = fmt.Sprintf("spend cap reached (spent=$%.4f + est=$%.4f > cap=$%.4f)",
				float64(l.spentNano)/float64(NanoPerDollar),
				float64(l.reservedNano+estInNano)/float64(NanoPerDollar),
				float64(l.capNano)/float64(NanoPerDollar))
			l.warnLocked("[tapwall:BUDGET] STOP-COCK TRIPPED: %s\n", l.tripReason)
			return Reservation{}, fmt.Errorf("%w: %s", ErrBudgetExceeded, l.tripReason)
		}
	}

	l.calls++
	l.reservedNano += estInNano
	return Reservation{
		active:      true,
		model:       model,
		rate:        rate,
		estInTokens: estInTokens,
		estInNano:   estInNano,
	}, nil
}

// CheckStreamDelta checks if an ongoing SSE response has exceeded the spend cap.
// Returns true if the stream must be aborted immediately.
func (l *Limiter) CheckStreamDelta(res Reservation, outputBytes int) bool {
	if l == nil || !res.active || l.capNano <= 0 {
		return false
	}
	estOutTokens := int64(outputBytes) / 4
	estOutNano := estOutTokens * res.rate.OutputNanoPerTok

	l.mu.Lock()
	defer l.mu.Unlock()
	projected := l.spentNano + l.reservedNano + estOutNano
	if projected > l.capNano {
		l.tripped = true
		l.tripReason = fmt.Sprintf("mid-stream spend cap reached (projected=$%.4f > cap=$%.4f)",
			float64(projected)/float64(NanoPerDollar),
			float64(l.capNano)/float64(NanoPerDollar))
		l.warnLocked("[tapwall:BUDGET] MID-STREAM ABORT: %s\n", l.tripReason)
		return true
	}
	return false
}

func (l *Limiter) Release(res Reservation) {
	if l == nil || !res.active {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.reservedNano -= res.estInNano
	if l.reservedNano < 0 {
		l.reservedNano = 0
	}
}

func (l *Limiter) Commit(res Reservation, respBody []byte) {
	if l == nil || !res.active {
		return
	}
	inTok, outTok, cachedTok, ok := ExtractUsageFromBody(respBody)
	if !ok {
		inTok = res.estInTokens
		outTok = int64(len(respBody)) / 4
		if len(respBody) > 0 && outTok < 1 {
			outTok = 1
		}
	}

	// Handle OpenAI cached_tokens (subset of prompt_tokens) cleanly.
	nonCachedIn := inTok - cachedTok
	if nonCachedIn < 0 {
		nonCachedIn = 0
		cachedTok = inTok
	}
	actualNano := nonCachedIn*res.rate.InputNanoPerTok + cachedTok*res.rate.CachedNanoPerTok + outTok*res.rate.OutputNanoPerTok

	l.mu.Lock()
	defer l.mu.Unlock()
	l.reservedNano -= res.estInNano
	if l.reservedNano < 0 {
		l.reservedNano = 0
	}
	l.spentNano += actualNano

	if l.capNano > 0 {
		if !l.warned80 && l.spentNano*10 >= l.capNano*8 {
			l.warned80 = true
			l.warnLocked("[tapwall:BUDGET] WARN: 80%%+ of spend cap used ($%.4f / $%.4f)\n",
				float64(l.spentNano)/float64(NanoPerDollar),
				float64(l.capNano)/float64(NanoPerDollar))
		}
		if !l.tripped && l.spentNano >= l.capNano {
			l.tripped = true
			l.tripReason = fmt.Sprintf("spend cap reached ($%.4f >= $%.4f)",
				float64(l.spentNano)/float64(NanoPerDollar),
				float64(l.capNano)/float64(NanoPerDollar))
			l.warnLocked("[tapwall:BUDGET] CAP REACHED: %s (next call blocked)\n", l.tripReason)
		}
	}
}

func (l *Limiter) warnLocked(format string, args ...any) {
	if l.cfg.WarnOut != nil {
		_, _ = fmt.Fprintf(l.cfg.WarnOut, format, args...)
	}
}

func ExtractModelFromRequest(reqBody []byte) string {
	trimmed := bytes.TrimSpace(reqBody)
	if len(trimmed) == 0 || len(trimmed) > 512*1024 || trimmed[0] != '{' {
		return ""
	}
	var obj struct {
		Model string `json:"model"`
	}
	if err := json.Unmarshal(trimmed, &obj); err != nil {
		return ""
	}
	return obj.Model
}

// ExtractUsageFromBody extracts token counts from OpenAI or Anthropic JSON or SSE payloads.
func ExtractUsageFromBody(body []byte) (inTok, outTok, cachedTok int64, ok bool) {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return 0, 0, 0, false
	}
	if trimmed[0] == '{' {
		return parseUsageJSON(trimmed)
	}

	// SSE stream: scan data: {...} lines and aggregate max/latest usage (Anthropic splits start/delta).
	sc := bufio.NewScanner(bytes.NewReader(trimmed))
	sc.Buffer(make([]byte, 64*1024), 2*1024*1024)
	var found bool
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if !bytes.HasPrefix(line, []byte("data:")) {
			continue
		}
		payload := bytes.TrimSpace(bytes.TrimPrefix(line, []byte("data:")))
		if len(payload) == 0 || bytes.Equal(payload, []byte("[DONE]")) || payload[0] != '{' {
			continue
		}
		i, o, c, uok := parseUsageJSON(payload)
		if uok {
			found = true
			if i > inTok {
				inTok = i
			}
			if o > outTok {
				outTok = o
			}
			if c > cachedTok {
				cachedTok = c
			}
		}
	}
	return inTok, outTok, cachedTok, found
}

func parseUsageJSON(raw []byte) (inTok, outTok, cachedTok int64, ok bool) {
	var doc struct {
		Usage *struct {
			PromptTokens         int64 `json:"prompt_tokens"`
			CompletionTokens     int64 `json:"completion_tokens"`
			InputTokens          int64 `json:"input_tokens"`
			OutputTokens         int64 `json:"output_tokens"`
			CacheReadInputTokens int64 `json:"cache_read_input_tokens"`
			PromptTokensDetails  *struct {
				CachedTokens int64 `json:"cached_tokens"`
			} `json:"prompt_tokens_details"`
		} `json:"usage"`
		Message *struct {
			Usage *struct {
				InputTokens          int64 `json:"input_tokens"`
				OutputTokens         int64 `json:"output_tokens"`
				CacheReadInputTokens int64 `json:"cache_read_input_tokens"`
			} `json:"usage"`
		} `json:"message"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return 0, 0, 0, false
	}
	if doc.Usage != nil {
		in := doc.Usage.PromptTokens
		if in == 0 {
			in = doc.Usage.InputTokens
		}
		out := doc.Usage.CompletionTokens
		if out == 0 {
			out = doc.Usage.OutputTokens
		}
		var cached int64
		if doc.Usage.PromptTokensDetails != nil {
			cached = doc.Usage.PromptTokensDetails.CachedTokens
		}
		if doc.Usage.CacheReadInputTokens > 0 {
			cached = doc.Usage.CacheReadInputTokens
			in += cached // Anthropic input_tokens excludes cache reads; unify on total prompt
		}
		if in > 0 || out > 0 {
			return in, out, cached, true
		}
	}
	if doc.Message != nil && doc.Message.Usage != nil {
		u := doc.Message.Usage
		in := u.InputTokens + u.CacheReadInputTokens
		if in > 0 || u.OutputTokens > 0 {
			return in, u.OutputTokens, u.CacheReadInputTokens, true
		}
	}
	return 0, 0, 0, false
}

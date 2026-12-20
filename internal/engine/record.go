package engine

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/kniajevich/tapwall/internal/adapter"
	"github.com/kniajevich/tapwall/internal/budget"
	"github.com/kniajevich/tapwall/internal/cassette"
	"github.com/kniajevich/tapwall/internal/causality"
	"github.com/kniajevich/tapwall/internal/detector"
	"github.com/kniajevich/tapwall/internal/firewall"
)

type RecordOptions struct {
	OutputPath   string // Optional: if empty, runs live guard without writing a .twc cassette.
	ListenAddr   string
	Upstream     string
	FWMode       firewall.Mode
	Redact       bool
	CapUSD       float64
	MaxCalls     uint64
	PriceInUSD   float64
	PriceOutUSD  float64
	FlushEvery   time.Duration
	Args         []string
	Env          []string
	Stdin        io.Reader
	Stdout       io.Writer
	Stderr       io.Writer
	WarnOut      io.Writer
	OnProxyReady func(baseURL string)
}

func RunRecord(ctx context.Context, opts RecordOptions) (int, error) {
	if opts.ListenAddr != "" && opts.Upstream == "" {
		return 2, fmt.Errorf("record: --upstream is required when --listen is set")
	}
	if opts.Upstream != "" && opts.ListenAddr == "" {
		opts.ListenAddr = "127.0.0.1:8787"
	}
	if len(opts.Args) == 0 && opts.ListenAddr == "" && opts.Stdin == nil {
		return 2, fmt.Errorf("record: specify a command after --, --listen/--upstream, or pipe stdin")
	}
	if opts.FlushEvery <= 0 {
		opts.FlushEvery = 250 * time.Millisecond
	}

	var (
		w        *cassette.Writer
		syncStop chan struct{}
	)
	if opts.OutputPath != "" {
		var err error
		w, err = cassette.Create(opts.OutputPath)
		if err != nil {
			return 1, err
		}
		syncStop = make(chan struct{})
		go func() {
			t := time.NewTicker(opts.FlushEvery)
			defer t.Stop()
			for {
				select {
				case <-t.C:
					_ = w.Sync()
				case <-syncStop:
					return
				}
			}
		}()
	}

	var lim *budget.Limiter
	if opts.CapUSD > 0 || opts.MaxCalls > 0 {
		lim = budget.NewLimiter(budget.Config{
			CapUSD:      opts.CapUSD,
			MaxCalls:    opts.MaxCalls,
			PriceInUSD:  opts.PriceInUSD,
			PriceOutUSD: opts.PriceOutUSD,
			WarnOut:     opts.WarnOut,
		})
	}

	p := &adapter.Pipeline{
		Writer:    w,
		Causality: causality.NewTracker(),
		Firewall:  firewall.NewEngine(firewall.Config{Mode: opts.FWMode, Redact: opts.Redact}),
		Budget:    lim,
		WarnOut:   opts.WarnOut,
	}

	var proxy *adapter.ProxyServer
	childEnv := append([]string(nil), opts.Env...)
	if opts.ListenAddr != "" {
		var err error
		proxy, err = adapter.StartProxy(ctx, adapter.ProxyConfig{
			ListenAddr: opts.ListenAddr,
			Upstream:   opts.Upstream,
		}, p)
		if err != nil {
			if syncStop != nil {
				close(syncStop)
			}
			if w != nil {
				_ = w.Close()
			}
			return 1, err
		}
		childEnv = append(childEnv, "TAPWALL_PROXY_URL="+proxy.BaseURL())
		if opts.OnProxyReady != nil {
			opts.OnProxyReady(proxy.BaseURL())
		}
	}

	var (
		exitCode int
		runErr   error
	)
	switch {
	case len(opts.Args) > 0:
		exitCode, runErr = adapter.RunExec(ctx, adapter.ExecConfig{
			Args:   opts.Args,
			Env:    childEnv,
			Stdin:  opts.Stdin,
			Stdout: opts.Stdout,
			Stderr: opts.Stderr,
		}, p)
	case opts.Stdin != nil && opts.ListenAddr == "":
		runErr = adapter.RecordStream(ctx, opts.Stdin, opts.Stdout, cassette.SourceRawPipe, detector.FormatUnknown, p, 0)
		if errors.Is(runErr, adapter.ErrBlockedByFirewall) {
			exitCode = 13
		} else if runErr != nil {
			exitCode = 1
		}
	default:
		<-ctx.Done()
	}

	if proxy != nil {
		_ = proxy.Close()
	}
	if syncStop != nil {
		close(syncStop)
	}
	if w != nil {
		if closeErr := w.Close(); closeErr != nil && runErr == nil {
			runErr = closeErr
			exitCode = 1
		}
	}

	if lim != nil && lim.Enabled() && opts.WarnOut != nil {
		st := lim.Status()
		_, _ = fmt.Fprintf(opts.WarnOut, "[tapwall:budget] summary: calls=%d spent=$%.4f cap=$%.4f tripped=%v\n",
			st.Calls, st.SpentUSD(), st.CapUSD(), st.Tripped)
	}
	return exitCode, runErr
}

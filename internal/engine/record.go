package engine

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/kniajevich/tapwall/internal/adapter"
	"github.com/kniajevich/tapwall/internal/cassette"
	"github.com/kniajevich/tapwall/internal/causality"
	"github.com/kniajevich/tapwall/internal/detector"
	"github.com/kniajevich/tapwall/internal/firewall"
)

type RecordOptions struct {
	OutputPath   string
	ListenAddr   string
	Upstream     string
	FWMode       firewall.Mode
	Redact       bool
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
	if opts.OutputPath == "" {
		return 2, fmt.Errorf("record: output path is required")
	}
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

	w, err := cassette.Create(opts.OutputPath)
	if err != nil {
		return 1, err
	}

	syncStop := make(chan struct{})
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

	p := &adapter.Pipeline{
		Writer:    w,
		Causality: causality.NewTracker(),
		Firewall:  firewall.NewEngine(firewall.Config{Mode: opts.FWMode, Redact: opts.Redact}),
		WarnOut:   opts.WarnOut,
	}

	var proxy *adapter.ProxyServer
	childEnv := append([]string(nil), opts.Env...)
	if opts.ListenAddr != "" {
		proxy, err = adapter.StartProxy(ctx, adapter.ProxyConfig{
			ListenAddr: opts.ListenAddr,
			Upstream:   opts.Upstream,
		}, p)
		if err != nil {
			close(syncStop)
			_ = w.Close()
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
	close(syncStop)
	if closeErr := w.Close(); closeErr != nil && runErr == nil {
		runErr = closeErr
		exitCode = 1
	}
	return exitCode, runErr
}

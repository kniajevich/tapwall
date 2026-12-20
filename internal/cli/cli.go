package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/kniajevich/tapwall/internal/adapter"
	"github.com/kniajevich/tapwall/internal/cassette"
	"github.com/kniajevich/tapwall/internal/engine"
	"github.com/kniajevich/tapwall/internal/firewall"
)

const Version = "0.3.0"

func Run(args []string) int {
	if len(args) == 0 {
		printUsage(os.Stderr)
		return 2
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	switch args[0] {
	case "version", "--version", "-v":
		fmt.Printf("tapwall %s\n", Version)
		return 0
	case "help", "--help", "-h":
		printUsage(os.Stdout)
		return 0
	case "record":
		return cmdRecord(ctx, args[1:], false)
	case "guard":
		return cmdRecord(ctx, args[1:], true)
	case "replay":
		return cmdReplay(ctx, args[1:])
	case "diff":
		return cmdDiff(args[1:])
	case "inspect":
		return cmdInspect(args[1:])
	case "repair":
		return cmdRepair(args[1:])
	default:
		fmt.Fprintf(os.Stderr, "tapwall: unknown command %q\n\n", args[0])
		printUsage(os.Stderr)
		return 2
	}
}

func cmdRecord(ctx context.Context, args []string, guardMode bool) int {
	flagArgs, cmdArgs := splitDashDash(args)
	name := "record"
	defFW := "warn"
	defRedact := false
	if guardMode {
		name = "guard"
		defFW = "block"
		defRedact = true
	}

	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	outPath := fs.String("o", "", "output cassette file (.twc; optional in guard mode)")
	listen := fs.String("listen", "", "HTTP reverse-proxy listen address (e.g. 127.0.0.1:8787)")
	upstream := fs.String("upstream", "", "upstream base URL for HTTP proxy")
	fwStr := fs.String("fw", defFW, "firewall mode: off|warn|block")
	redact := fs.Bool("redact", defRedact, "redact detected secrets inside cassette")
	capUSD := fs.Float64("cap", 0, "hard spend cap in USD for LLM API calls (0 = unlimited)")
	maxCalls := fs.Uint64("max-calls", 0, "max outbound/tool calls before tripping stop-cock (0 = unlimited)")
	priceIn := fs.Float64("price-in", 0, "override input token price in USD per 1M tokens")
	priceOut := fs.Float64("price-out", 0, "override output token price in USD per 1M tokens")
	flushMs := fs.Int("flush-ms", 250, "periodic fsync interval in ms")

	if err := fs.Parse(flagArgs); err != nil {
		return 2
	}
	if len(cmdArgs) == 0 {
		cmdArgs = fs.Args()
	}

	fwMode, err := firewall.ParseMode(*fwStr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "tapwall %s: %v\n", name, err)
		return 2
	}

	output := *outPath
	if output == "" && !guardMode {
		output = fmt.Sprintf("trace-%s.twc", time.Now().Format("20060102-150405"))
	}

	var stdinReader io.Reader
	if len(cmdArgs) > 0 || (*listen == "" && *upstream == "") {
		stdinReader = os.Stdin
	}

	code, err := engine.RunRecord(ctx, engine.RecordOptions{
		OutputPath:  output,
		ListenAddr:  *listen,
		Upstream:    *upstream,
		FWMode:      fwMode,
		Redact:      *redact,
		CapUSD:      *capUSD,
		MaxCalls:    *maxCalls,
		PriceInUSD:  *priceIn,
		PriceOutUSD: *priceOut,
		FlushEvery:  time.Duration(*flushMs) * time.Millisecond,
		Args:        cmdArgs,
		Stdin:       stdinReader,
		Stdout:      os.Stdout,
		Stderr:      os.Stderr,
		WarnOut:     os.Stderr,
		OnProxyReady: func(baseURL string) {
			if *capUSD > 0 {
				fmt.Fprintf(os.Stderr, "[tapwall] proxy listening on %s -> %s (cap=$%.2f)\n", baseURL, *upstream, *capUSD)
			} else {
				fmt.Fprintf(os.Stderr, "[tapwall] proxy listening on %s -> %s\n", baseURL, *upstream)
			}
		},
	})
	if err != nil && !errors.Is(err, context.Canceled) {
		if errors.Is(err, adapter.ErrBlockedByFirewall) {
			if output != "" {
				fmt.Fprintf(os.Stderr, "[tapwall] execution halted by firewall -> %s\n", output)
			} else {
				fmt.Fprintln(os.Stderr, "[tapwall] execution halted by firewall")
			}
		} else {
			fmt.Fprintf(os.Stderr, "tapwall %s: %v\n", name, err)
		}
	}
	return code
}

func cmdReplay(ctx context.Context, args []string) int {
	flagArgs, cmdArgs := splitDashDash(args)
	fs := flag.NewFlagSet("replay", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	modeStr := fs.String("mode", "", "replay mode: strict|mock")
	listen := fs.String("listen", "", "HTTP mock server listen address")
	upstream := fs.String("upstream", "", "fallback upstream URL when --on-miss=passthrough")
	onMissStr := fs.String("on-miss", "fail", "mock miss policy: fail|passthrough")
	mockMatchStr := fs.String("mock-match", "exact", "mock request matching: exact|normalized|method-path")
	stdioRPC := fs.Bool("stdio-rpc", false, "run as MCP/JSON-RPC stdio mock server")
	speed := fs.Float64("speed", 0, "strict replay time multiplier (0 = instant, 1.0 = real-time)")

	if err := fs.Parse(flagArgs); err != nil {
		return 2
	}
	rest := fs.Args()
	if len(rest) == 0 {
		fmt.Fprintln(os.Stderr, "tapwall replay: missing <cassette.twc>")
		return 2
	}
	cassettePath := rest[0]
	if len(cmdArgs) == 0 && len(rest) > 1 {
		cmdArgs = rest[1:]
	}

	if *modeStr == "" {
		if *listen != "" || len(cmdArgs) > 0 || *stdioRPC {
			*modeStr = "mock"
		} else {
			*modeStr = "strict"
		}
	}
	mode, err := engine.ParseReplayMode(*modeStr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "tapwall replay: %v\n", err)
		return 2
	}
	onMiss, err := engine.ParseMissPolicy(*onMissStr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "tapwall replay: %v\n", err)
		return 2
	}
	mockMatch, err := engine.ParseMockMatchPolicy(*mockMatchStr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "tapwall replay: %v\n", err)
		return 2
	}

	code, err := engine.RunReplay(ctx, engine.ReplayOptions{
		CassettePath: cassettePath,
		Mode:         mode,
		ListenAddr:   *listen,
		Upstream:     *upstream,
		OnMiss:       onMiss,
		MockMatch:    mockMatch,
		StdioRPC:     *stdioRPC,
		Speed:        *speed,
		Args:         cmdArgs,
		Stdin:        os.Stdin,
		Stdout:       os.Stdout,
		Stderr:       os.Stderr,
		WarnOut:      os.Stderr,
		OnProxyReady: func(baseURL string) {
			fmt.Fprintf(os.Stderr, "[tapwall] mock replay listening on %s\n", baseURL)
		},
	})
	if err != nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintf(os.Stderr, "tapwall replay: %v\n", err)
	}
	return code
}

func cmdDiff(args []string) int {
	fs := flag.NewFlagSet("diff", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	ignoreNoise := fs.Bool("ignore-noise", true, "skip NOISE-flagged frames during diff")
	strictBytes := fs.Bool("strict-bytes", false, "compare raw bytes and metadata strictly")
	asJSON := fs.Bool("json", false, "emit JSON output")

	if err := fs.Parse(args); err != nil {
		return 2
	}
	rest := fs.Args()
	if len(rest) != 2 {
		fmt.Fprintln(os.Stderr, "tapwall diff: usage: tapwall diff [flags] <a.twc> <b.twc>")
		return 2
	}

	res, err := engine.RunDiff(rest[0], rest[1], engine.DiffOptions{
		IgnoreNoise: *ignoreNoise,
		StrictBytes: *strictBytes,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "tapwall diff: %v\n", err)
		return 2
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(res)
	} else {
		engine.FormatDiffText(os.Stdout, res)
	}
	if res.Identical {
		return 0
	}
	return 1
}

func cmdInspect(args []string) int {
	fs := flag.NewFlagSet("inspect", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	asJSON := fs.Bool("json", false, "emit JSON output")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	rest := fs.Args()
	if len(rest) != 1 {
		fmt.Fprintln(os.Stderr, "tapwall inspect: usage: tapwall inspect [--json] <cassette.twc>")
		return 2
	}
	if err := engine.RunInspect(rest[0], os.Stdout, *asJSON); err != nil {
		fmt.Fprintf(os.Stderr, "tapwall inspect: %v\n", err)
		return 1
	}
	return 0
}

func cmdRepair(args []string) int {
	fs := flag.NewFlagSet("repair", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	rest := fs.Args()
	if len(rest) != 1 {
		fmt.Fprintln(os.Stderr, "tapwall repair: usage: tapwall repair <cassette.twc>")
		return 2
	}
	rep, err := cassette.Repair(rest[0])
	if err != nil {
		fmt.Fprintf(os.Stderr, "tapwall repair: %v\n", err)
		return 1
	}
	fmt.Printf("cassette=%s recovered=%v valid_records=%d truncated_bytes=%d\n",
		rest[0], rep.Recovered, rep.ValidRecords, rep.TruncatedBytes)
	return 0
}

func splitDashDash(args []string) (flagArgs, cmdArgs []string) {
	for i, a := range args {
		if strings.TrimSpace(a) == "--" {
			return args[:i], args[i+1:]
		}
	}
	return args, nil
}

func printUsage(w io.Writer) {
	_, _ = fmt.Fprintln(w, `tapwall - adaptive zero-config replay firewall & LLM spend-cap

Usage:
  tapwall guard   [flags] [-- <cmd> [args...]]   # live spend-cap + block + redact (no .twc unless -o)
  tapwall record  [flags] [-- <cmd> [args...]]
  tapwall replay  [flags] <cassette.twc> [-- <cmd> [args...]]
  tapwall diff    [flags] <a.twc> <b.twc>
  tapwall inspect [--json] <cassette.twc>
  tapwall repair  <cassette.twc>
  tapwall version`)
}

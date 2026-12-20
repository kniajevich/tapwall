package adapter

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sync"
	"time"

	"github.com/kniajevich/tapwall/internal/cassette"
	"github.com/kniajevich/tapwall/internal/detector"
)

type ExecConfig struct {
	Args      []string
	Env       []string
	Stdin     io.Reader
	Stdout    io.Writer
	Stderr    io.Writer
	IdleFlush time.Duration
}

// RunExec wraps a child process, recording stdin/stdout/stderr through p.
// If firewall blocks any stream, the child process is terminated immediately.
func RunExec(ctx context.Context, cfg ExecConfig, p *Pipeline) (int, error) {
	if len(cfg.Args) == 0 {
		return 2, fmt.Errorf("exec: missing command")
	}

	execCtx, cancelExec := context.WithCancel(ctx)
	defer cancelExec()

	cmd := exec.CommandContext(execCtx, cfg.Args[0], cfg.Args[1:]...)
	if len(cfg.Env) > 0 {
		cmd.Env = append(os.Environ(), cfg.Env...)
	}

	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		return 1, fmt.Errorf("stdout pipe: %w", err)
	}
	stderrPipe, err := cmd.StderrPipe()
	if err != nil {
		return 1, fmt.Errorf("stderr pipe: %w", err)
	}

	var stdinPipe io.WriteCloser
	if cfg.Stdin != nil {
		stdinPipe, err = cmd.StdinPipe()
		if err != nil {
			return 1, fmt.Errorf("stdin pipe: %w", err)
		}
	}

	if err := cmd.Start(); err != nil {
		return 127, fmt.Errorf("start %q: %w", cfg.Args[0], err)
	}

	var (
		blockedMu sync.Mutex
		blocked   bool
		streamErr error
	)
	recordStreamErr := func(err error) {
		if err == nil || errors.Is(err, context.Canceled) {
			return
		}
		blockedMu.Lock()
		if errors.Is(err, ErrBlockedByFirewall) {
			blocked = true
			cancelExec()
		} else if streamErr == nil {
			streamErr = err
		}
		blockedMu.Unlock()
	}

	if stdinPipe != nil {
		go func() {
			err := RecordStream(execCtx, cfg.Stdin, stdinPipe, cassette.SourceStdin, detector.FormatUnknown, p, cfg.IdleFlush)
			_ = stdinPipe.Close()
			recordStreamErr(err)
		}()
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		recordStreamErr(RecordStream(execCtx, stdoutPipe, cfg.Stdout, cassette.SourceStdout, detector.FormatUnknown, p, cfg.IdleFlush))
	}()
	go func() {
		defer wg.Done()
		recordStreamErr(RecordStream(execCtx, stderrPipe, cfg.Stderr, cassette.SourceStderr, detector.FormatUnknown, p, cfg.IdleFlush))
	}()

	// Drain stdout/stderr pipes to EOF before cmd.Wait() per os/exec contract.
	wg.Wait()
	waitErr := cmd.Wait()
	cancelExec()
	if stdinPipe != nil {
		_ = stdinPipe.Close()
	}

	blockedMu.Lock()
	isBlocked := blocked
	sErr := streamErr
	blockedMu.Unlock()

	if isBlocked {
		return 13, ErrBlockedByFirewall
	}
	if waitErr != nil {
		var exitErr *exec.ExitError
		if errors.As(waitErr, &exitErr) {
			return exitErr.ExitCode(), nil
		}
		return 1, waitErr
	}
	if sErr != nil {
		return 1, sErr
	}
	return 0, nil
}

package adapter

import (
	"context"
	"errors"
	"io"
	"time"

	"github.com/kniajevich/tapwall/internal/detector"
)

const defaultIdleFlush = 15 * time.Millisecond

type readMsg struct {
	data []byte
	err  error
}

// RecordStream incrementally frames bytes from r, passes them through p, and forwards
// allowed frames to passthrough (if non-nil). Returns ErrBlockedByFirewall on block.
func RecordStream(ctx context.Context, r io.Reader, passthrough io.Writer, source uint16, forcedFormat detector.Format, p *Pipeline, idleFlush time.Duration) error {
	if idleFlush <= 0 {
		idleFlush = defaultIdleFlush
	}

	framer := detector.NewStreamFramer(forcedFormat)
	var noise detector.NoiseTracker

	ch := make(chan readMsg, 8)
	go func() {
		buf := make([]byte, 32*1024)
		for {
			n, err := r.Read(buf)
			var chunk []byte
			if n > 0 {
				chunk = make([]byte, n)
				copy(chunk, buf[:n])
			}
			select {
			case ch <- readMsg{data: chunk, err: err}:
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
			res, err := p.ProcessFrame(source, fr.Op, 0, fr.Format, fr.Meta, fr.Payload, &noise)
			if err != nil {
				return err
			}
			if res.Blocked {
				return ErrBlockedByFirewall
			}
			if passthrough != nil && len(fr.Payload) > 0 {
				if _, werr := passthrough.Write(fr.Payload); werr != nil {
					return werr
				}
			}
		}
		return nil
	}

	timer := time.NewTimer(idleFlush)
	if !timer.Stop() {
		select {
		case <-timer.C:
		default:
		}
	}
	defer timer.Stop()

	resetTimer := func() {
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		timer.Reset(idleFlush)
	}

	for {
		select {
		case <-ctx.Done():
			_ = handleFrames(framer.Flush())
			return ctx.Err()
		case <-timer.C:
			if err := handleFrames(framer.Flush()); err != nil {
				return err
			}
		case msg := <-ch:
			if len(msg.data) > 0 {
				if err := handleFrames(framer.Push(msg.data)); err != nil {
					return err
				}
				resetTimer()
			}
			if msg.err != nil {
				if err := handleFrames(framer.Flush()); err != nil {
					return err
				}
				if errors.Is(msg.err, io.EOF) {
					return nil
				}
				return msg.err
			}
		}
	}
}

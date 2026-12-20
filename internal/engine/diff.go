package engine

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"io"
	"strings"

	"github.com/kniajevich/tapwall/internal/cassette"
)

type DiffOptions struct {
	IgnoreNoise bool
	StrictBytes bool
}

type DiffStep struct {
	Kind     string `json:"kind"`
	SeqA     uint64 `json:"seq_a,omitempty"`
	SeqB     uint64 `json:"seq_b,omitempty"`
	Source   uint16 `json:"source,omitempty"`
	OpA      uint16 `json:"op_a,omitempty"`
	OpB      uint16 `json:"op_b,omitempty"`
	HashA    string `json:"hash_a,omitempty"`
	HashB    string `json:"hash_b,omitempty"`
	PreviewA string `json:"preview_a,omitempty"`
	PreviewB string `json:"preview_b,omitempty"`
}

type DiffResult struct {
	TotalA    int        `json:"total_a"`
	TotalB    int        `json:"total_b"`
	ComparedA int        `json:"compared_a"`
	ComparedB int        `json:"compared_b"`
	Identical bool       `json:"identical"`
	Diffs     []DiffStep `json:"diffs,omitempty"`
}

func RunDiff(pathA, pathB string, opts DiffOptions) (DiffResult, error) {
	ra, _, err := cassette.OpenRecover(pathA)
	if err != nil {
		return DiffResult{}, fmt.Errorf("open %q: %w", pathA, err)
	}
	defer ra.Close()

	rb, _, err := cassette.OpenRecover(pathB)
	if err != nil {
		return DiffResult{}, fmt.Errorf("open %q: %w", pathB, err)
	}
	defer rb.Close()

	recA, totalA, err := loadFilteredRecords(ra, opts.IgnoreNoise)
	if err != nil {
		return DiffResult{}, err
	}
	recB, totalB, err := loadFilteredRecords(rb, opts.IgnoreNoise)
	if err != nil {
		return DiffResult{}, err
	}

	res := DiffResult{
		TotalA:    totalA,
		TotalB:    totalB,
		ComparedA: len(recA),
		ComparedB: len(recB),
	}

	minLen := len(recA)
	if len(recB) < minLen {
		minLen = len(recB)
	}

	for i := 0; i < minLen; i++ {
		a, b := recA[i], recB[i]
		if a.Source != b.Source || a.Op != b.Op {
			res.Diffs = append(res.Diffs, DiffStep{
				Kind:     "op_mismatch",
				SeqA:     a.Seq,
				SeqB:     b.Seq,
				Source:   a.Source,
				OpA:      a.Op,
				OpB:      b.Op,
				HashA:    shortHash(a.PayloadHash),
				HashB:    shortHash(b.PayloadHash),
				PreviewA: safePreview(a.Payload),
				PreviewB: safePreview(b.Payload),
			})
			continue
		}
		payloadDiff := a.PayloadHash != b.PayloadHash
		if opts.StrictBytes && !payloadDiff {
			payloadDiff = !bytes.Equal(a.Payload, b.Payload) || !bytes.Equal(a.Meta, b.Meta)
		}
		if payloadDiff {
			res.Diffs = append(res.Diffs, DiffStep{
				Kind:     "changed",
				SeqA:     a.Seq,
				SeqB:     b.Seq,
				Source:   a.Source,
				OpA:      a.Op,
				OpB:      b.Op,
				HashA:    shortHash(a.PayloadHash),
				HashB:    shortHash(b.PayloadHash),
				PreviewA: safePreview(a.Payload),
				PreviewB: safePreview(b.Payload),
			})
		}
	}

	for i := minLen; i < len(recA); i++ {
		a := recA[i]
		res.Diffs = append(res.Diffs, DiffStep{
			Kind:     "only_in_a",
			SeqA:     a.Seq,
			Source:   a.Source,
			OpA:      a.Op,
			HashA:    shortHash(a.PayloadHash),
			PreviewA: safePreview(a.Payload),
		})
	}
	for i := minLen; i < len(recB); i++ {
		b := recB[i]
		res.Diffs = append(res.Diffs, DiffStep{
			Kind:     "only_in_b",
			SeqB:     b.Seq,
			Source:   b.Source,
			OpB:      b.Op,
			HashB:    shortHash(b.PayloadHash),
			PreviewB: safePreview(b.Payload),
		})
	}

	res.Identical = len(res.Diffs) == 0
	return res, nil
}

func loadFilteredRecords(r *cassette.Reader, ignoreNoise bool) ([]*cassette.Record, int, error) {
	var out []*cassette.Record
	total := 0
	err := r.Iter(func(rec *cassette.Record) error {
		total++
		if ignoreNoise && rec.Flags&cassette.FlagNoise != 0 {
			return nil
		}
		out = append(out, rec)
		return nil
	})
	return out, total, err
}

func FormatDiffText(w io.Writer, res DiffResult) {
	_, _ = fmt.Fprintf(w, "diff summary: A=%d (%d compared), B=%d (%d compared), divergences=%d\n",
		res.TotalA, res.ComparedA, res.TotalB, res.ComparedB, len(res.Diffs))
	if res.Identical {
		_, _ = fmt.Fprintln(w, "IDENTICAL: no divergences found")
		return
	}
	for _, d := range res.Diffs {
		switch d.Kind {
		case "changed", "op_mismatch":
			_, _ = fmt.Fprintf(w, "~ [%s] seqA=%d (%s/%s %s) != seqB=%d (%s/%s %s)\n",
				d.Kind, d.SeqA, sourceName(d.Source), opName(d.OpA), d.HashA, d.SeqB, sourceName(d.Source), opName(d.OpB), d.HashB)
			_, _ = fmt.Fprintf(w, "    - A: %s\n    + B: %s\n", d.PreviewA, d.PreviewB)
		case "only_in_a":
			_, _ = fmt.Fprintf(w, "- [only_in_a] seqA=%d (%s/%s %s): %s\n",
				d.SeqA, sourceName(d.Source), opName(d.OpA), d.HashA, d.PreviewA)
		case "only_in_b":
			_, _ = fmt.Fprintf(w, "+ [only_in_b] seqB=%d (%s/%s %s): %s\n",
				d.SeqB, sourceName(d.Source), opName(d.OpB), d.HashB, d.PreviewB)
		}
	}
}

func shortHash(h [32]byte) string {
	return hex.EncodeToString(h[:6])
}

func safePreview(b []byte) string {
	if len(b) == 0 {
		return "<empty>"
	}
	const maxLen = 72
	s := strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == '\t' {
			return ' '
		}
		if r < 0x20 || r == 0x7f {
			return '.'
		}
		return r
	}, string(b))
	if len(s) > maxLen {
		return s[:maxLen] + "..."
	}
	return s
}

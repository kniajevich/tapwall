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

	res.Diffs = computeDiffLCS(recA, recB, opts.StrictBytes)
	res.Identical = len(res.Diffs) == 0
	return res, nil
}

func recordsEqual(a, b *cassette.Record, strictBytes bool) bool {
	if a.Source != b.Source || a.Op != b.Op || a.PayloadHash != b.PayloadHash {
		return false
	}
	if strictBytes {
		return bytes.Equal(a.Payload, b.Payload) && bytes.Equal(a.Meta, b.Meta)
	}
	return true
}

type rawDiffOp struct {
	kind byte // 'A' or 'B'
	rec  *cassette.Record
}

// computeDiffLCS trims matching prefix/suffix in O(N), then runs linear-space
// Hirschberg LCS (O(M) memory) on arbitrarily large traces with zero cascade.
func computeDiffLCS(recA, recB []*cassette.Record, strictBytes bool) []DiffStep {
	n, m := len(recA), len(recB)
	pref := 0
	for pref < n && pref < m && recordsEqual(recA[pref], recB[pref], strictBytes) {
		pref++
	}
	suf := 0
	for suf < n-pref && suf < m-pref && recordsEqual(recA[n-1-suf], recB[m-1-suf], strictBytes) {
		suf++
	}

	midA := recA[pref : n-suf]
	midB := recB[pref : m-suf]

	var raw []rawDiffOp
	hirschbergRawOps(midA, midB, strictBytes, &raw)
	return coalesceRawDiffs(raw)
}

func hirschbergRawOps(a, b []*cassette.Record, strictBytes bool, out *[]rawDiffOp) {
	if len(a) == 0 {
		for _, r := range b {
			*out = append(*out, rawDiffOp{kind: 'B', rec: r})
		}
		return
	}
	if len(b) == 0 {
		for _, r := range a {
			*out = append(*out, rawDiffOp{kind: 'A', rec: r})
		}
		return
	}
	if len(a) == 1 {
		for j, rb := range b {
			if recordsEqual(a[0], rb, strictBytes) {
				for _, r := range b[:j] {
					*out = append(*out, rawDiffOp{kind: 'B', rec: r})
				}
				for _, r := range b[j+1:] {
					*out = append(*out, rawDiffOp{kind: 'B', rec: r})
				}
				return
			}
		}
		*out = append(*out, rawDiffOp{kind: 'A', rec: a[0]})
		for _, r := range b {
			*out = append(*out, rawDiffOp{kind: 'B', rec: r})
		}
		return
	}
	if len(a)*len(b) <= 250_000 {
		dpRawOps(a, b, strictBytes, out)
		return
	}

	mid := len(a) / 2
	l1 := lcsLastRow(a[:mid], b, strictBytes)
	l2 := lcsLastRowRev(a[mid:], b, strictBytes)
	split := 0
	best := int32(-1)
	for k := 0; k <= len(b); k++ {
		if s := l1[k] + l2[k]; s > best {
			best = s
			split = k
		}
	}
	hirschbergRawOps(a[:mid], b[:split], strictBytes, out)
	hirschbergRawOps(a[mid:], b[split:], strictBytes, out)
}

func lcsLastRow(a, b []*cassette.Record, strictBytes bool) []int32 {
	m := len(b)
	prev := make([]int32, m+1)
	cur := make([]int32, m+1)
	for i := 0; i < len(a); i++ {
		cur[0] = 0
		ai := a[i]
		for j := 0; j < m; j++ {
			if recordsEqual(ai, b[j], strictBytes) {
				cur[j+1] = prev[j] + 1
			} else if prev[j+1] >= cur[j] {
				cur[j+1] = prev[j+1]
			} else {
				cur[j+1] = cur[j]
			}
		}
		prev, cur = cur, prev
	}
	return prev
}

func lcsLastRowRev(a, b []*cassette.Record, strictBytes bool) []int32 {
	n, m := len(a), len(b)
	prev := make([]int32, m+1)
	cur := make([]int32, m+1)
	for i := n - 1; i >= 0; i-- {
		cur[m] = 0
		ai := a[i]
		for j := m - 1; j >= 0; j-- {
			if recordsEqual(ai, b[j], strictBytes) {
				cur[j] = prev[j+1] + 1
			} else if prev[j] >= cur[j+1] {
				cur[j] = prev[j]
			} else {
				cur[j] = cur[j+1]
			}
		}
		prev, cur = cur, prev
	}
	return prev
}

func dpRawOps(recA, recB []*cassette.Record, strictBytes bool, out *[]rawDiffOp) {
	n, m := len(recA), len(recB)
	dp := make([]int32, (n+1)*(m+1))
	stride := m + 1
	for i := n - 1; i >= 0; i-- {
		for j := m - 1; j >= 0; j-- {
			if recordsEqual(recA[i], recB[j], strictBytes) {
				dp[i*stride+j] = dp[(i+1)*stride+(j+1)] + 1
			} else if dp[(i+1)*stride+j] >= dp[i*stride+(j+1)] {
				dp[i*stride+j] = dp[(i+1)*stride+j]
			} else {
				dp[i*stride+j] = dp[i*stride+(j+1)]
			}
		}
	}

	i, j := 0, 0
	for i < n && j < m {
		if recordsEqual(recA[i], recB[j], strictBytes) {
			i++
			j++
		} else if dp[(i+1)*stride+j] >= dp[i*stride+(j+1)] {
			*out = append(*out, rawDiffOp{kind: 'A', rec: recA[i]})
			i++
		} else {
			*out = append(*out, rawDiffOp{kind: 'B', rec: recB[j]})
			j++
		}
	}
	for ; i < n; i++ {
		*out = append(*out, rawDiffOp{kind: 'A', rec: recA[i]})
	}
	for ; j < m; j++ {
		*out = append(*out, rawDiffOp{kind: 'B', rec: recB[j]})
	}
}

func coalesceRawDiffs(raw []rawDiffOp) []DiffStep {
	var diffs []DiffStep
	idx := 0
	for idx < len(raw) {
		if raw[idx].kind == 'A' {
			aStart := idx
			for idx < len(raw) && raw[idx].kind == 'A' {
				idx++
			}
			aEnd := idx
			bStart := idx
			for idx < len(raw) && raw[idx].kind == 'B' {
				idx++
			}
			bEnd := idx

			aSlice := raw[aStart:aEnd]
			bSlice := raw[bStart:bEnd]
			paired := len(aSlice)
			if len(bSlice) < paired {
				paired = len(bSlice)
			}
			k := 0
			for k < paired && aSlice[k].rec.Source == bSlice[k].rec.Source {
				a, b := aSlice[k].rec, bSlice[k].rec
				kind := "changed"
				if a.Op != b.Op {
					kind = "op_mismatch"
				}
				diffs = append(diffs, DiffStep{
					Kind:     kind,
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
				k++
			}
			for x := k; x < len(aSlice); x++ {
				a := aSlice[x].rec
				diffs = append(diffs, DiffStep{
					Kind:     "only_in_a",
					SeqA:     a.Seq,
					Source:   a.Source,
					OpA:      a.Op,
					HashA:    shortHash(a.PayloadHash),
					PreviewA: safePreview(a.Payload),
				})
			}
			for y := k; y < len(bSlice); y++ {
				b := bSlice[y].rec
				diffs = append(diffs, DiffStep{
					Kind:     "only_in_b",
					SeqB:     b.Seq,
					Source:   b.Source,
					OpB:      b.Op,
					HashB:    shortHash(b.PayloadHash),
					PreviewB: safePreview(b.Payload),
				})
			}
			continue
		}
		b := raw[idx].rec
		diffs = append(diffs, DiffStep{
			Kind:     "only_in_b",
			SeqB:     b.Seq,
			Source:   b.Source,
			OpB:      b.Op,
			HashB:    shortHash(b.PayloadHash),
			PreviewB: safePreview(b.Payload),
		})
		idx++
	}
	return diffs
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

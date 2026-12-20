package cassette

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func buildUnsealedSample(t *testing.T, count int) (string, []byte, [][]byte) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "crashed.twc")
	w, err := Create(path)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	payloads := make([][]byte, 0, count)
	for i := 0; i < count; i++ {
		meta := make([]byte, i%9)
		for j := range meta {
			meta[j] = byte('m' + j)
		}
		payload := make([]byte, (i%23)+3)
		for j := range payload {
			payload[j] = byte((i*7 + j) & 0xFF)
		}
		payloads = append(payloads, payload)
		if _, err := w.Append(EventInput{
			Source:   SourceStdout,
			Op:       OpIOChunk,
			Meta:     meta,
			Payload:  payload,
			TsMonoNs: uint64((i + 1) * 500),
		}); err != nil {
			t.Fatalf("Append %d: %v", i, err)
		}
	}
	if err := w.Sync(); err != nil {
		t.Fatalf("Sync: %v", err)
	}
	// Read raw unsealed bytes while simulating SIGKILL (do not call w.Close).
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	_ = w.f.Close()
	return path, raw, payloads
}

func TestOpenRecover_TornWriteEveryByteOffset(t *testing.T) {
	const total = 12
	_, raw, payloads := buildUnsealedSample(t, total)

	// Cut 0..220 bytes from tail so cuts hit padding, payload, meta, and record headers.
	maxCut := len(raw) - FileHeaderSize
	if maxCut > 220 {
		maxCut = 220
	}
	for cut := 0; cut <= maxCut; cut++ {
		p := filepath.Join(t.TempDir(), "torn.twc")
		truncated := raw[:len(raw)-cut]
		if err := os.WriteFile(p, truncated, 0o600); err != nil {
			t.Fatalf("WriteFile cut=%d: %v", cut, err)
		}

		r, rep, err := OpenRecover(p)
		if err != nil {
			t.Fatalf("OpenRecover cut=%d: %v", cut, err)
		}
		if !rep.Recovered {
			_ = r.Close()
			t.Fatalf("cut=%d expected Recovered=true", cut)
		}
		if cut == 0 && rep.ValidRecords != total {
			_ = r.Close()
			t.Fatalf("cut=0 expected %d valid records, got %d", total, rep.ValidRecords)
		}
		if cut > 0 && rep.ValidRecords > total {
			_ = r.Close()
			t.Fatalf("cut=%d recovered impossible count %d", cut, rep.ValidRecords)
		}

		for seq := uint64(1); seq <= rep.ValidRecords; seq++ {
			rec, err := r.ReadAtSeq(seq)
			if err != nil {
				_ = r.Close()
				t.Fatalf("cut=%d ReadAtSeq(%d): %v", cut, seq, err)
			}
			if !bytes.Equal(rec.Payload, payloads[seq-1]) {
				_ = r.Close()
				t.Fatalf("cut=%d seq=%d payload mismatch", cut, seq)
			}
			if sha256.Sum256(rec.Payload) != rec.PayloadHash {
				_ = r.Close()
				t.Fatalf("cut=%d seq=%d hash mismatch", cut, seq)
			}
		}
		_ = r.Close()
	}
}

func TestRepair_MakesCassetteStrictlyOpenable(t *testing.T) {
	const total = 10
	path, raw, payloads := buildUnsealedSample(t, total)

	// Simulate partial record header + random torn tail (37 bytes).
	tornTail := append([]byte{'T', 'W', 'R', 'E'}, make([]byte, 33)...)
	tornTail[12] = 0xAB
	if err := os.WriteFile(path, append(raw, tornTail...), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	if _, err := Open(path); !errors.Is(err, ErrUnsealed) {
		t.Fatalf("expected ErrUnsealed before repair, got %v", err)
	}

	rep, err := Repair(path)
	if err != nil {
		t.Fatalf("Repair: %v", err)
	}
	if !rep.Recovered || rep.ValidRecords != total || rep.TruncatedBytes != uint64(len(tornTail)) {
		t.Fatalf("unexpected repair report: %+v", rep)
	}

	r, err := Open(path)
	if err != nil {
		t.Fatalf("strict Open after Repair: %v", err)
	}
	if r.Count() != total {
		_ = r.Close()
		t.Fatalf("expected %d records, got %d", total, r.Count())
	}
	for seq := uint64(1); seq <= total; seq++ {
		rec, err := r.ReadAtSeq(seq)
		if err != nil || !bytes.Equal(rec.Payload, payloads[seq-1]) {
			_ = r.Close()
			t.Fatalf("ReadAtSeq(%d) after repair failed: %v", seq, err)
		}
	}
	_ = r.Close()

	// Second Repair must be an idempotent no-op.
	rep2, err := Repair(path)
	if err != nil {
		t.Fatalf("second Repair: %v", err)
	}
	if rep2.Recovered || rep2.ValidRecords != total {
		t.Fatalf("expected no-op second repair, got %+v", rep2)
	}
}

func TestOpenRecover_CrashDuringIndexAndPadding(t *testing.T) {
	// 1. Crash during trailing alignment padding of last valid record.
	path, raw, payloads := buildUnsealedSample(t, 1)
	// Payload length for i=0 is 3, meta length 0 -> pad is 5 zero bytes at end.
	// Cut 2 bytes off padding: record itself is intact!
	cutPad := filepath.Join(t.TempDir(), "cut_pad.twc")
	if err := os.WriteFile(cutPad, raw[:len(raw)-2], 0o600); err != nil {
		t.Fatal(err)
	}
	rep, err := Repair(cutPad)
	if err != nil {
		t.Fatalf("Repair cutPad: %v", err)
	}
	if rep.ValidRecords != 1 {
		t.Fatalf("expected 1 valid record when cut inside padding, got %d", rep.ValidRecords)
	}
	r, err := Open(cutPad)
	if err != nil {
		t.Fatalf("Open cutPad after Repair: %v", err)
	}
	rec, err := r.ReadAtSeq(1)
	if err != nil || !bytes.Equal(rec.Payload, payloads[0]) {
		_ = r.Close()
		t.Fatalf("cutPad ReadAtSeq(1) failed: %v", err)
	}
	_ = r.Close()

	// 2. Crash during Index/Footer write on a sealed-header file.
	sealedPath := filepath.Join(t.TempDir(), "sealed_cut_footer.twc")
	w, err := Create(sealedPath)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 4; i++ {
		if _, err := w.Append(EventInput{Source: SourceStdin, Op: OpIOChunk, Payload: []byte("ok")}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	sealedBytes, err := os.ReadFile(sealedPath)
	if err != nil {
		t.Fatal(err)
	}
	// Truncate 10 bytes from footer.
	if err := os.WriteFile(sealedPath, sealedBytes[:len(sealedBytes)-10], 0o600); err != nil {
		t.Fatal(err)
	}
	r2, rep2, err := OpenRecover(sealedPath)
	if err != nil {
		t.Fatalf("OpenRecover truncated footer: %v", err)
	}
	defer r2.Close()
	if !rep2.Recovered || rep2.ValidRecords != 4 {
		t.Fatalf("expected 4 recovered records, got %+v", rep2)
	}
	_ = path
}

func TestOpenRecover_CorruptFileHeaderFails(t *testing.T) {
	p := filepath.Join(t.TempDir(), "tiny.twc")
	if err := os.WriteFile(p, []byte("TWC1short"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := OpenRecover(p); !errors.Is(err, ErrInvalidLayout) {
		t.Fatalf("expected ErrInvalidLayout for tiny file, got %v", err)
	}

	// Valid size, invalid magic.
	badHdr := make([]byte, FileHeaderSize)
	copy(badHdr, "NOPE")
	if err := os.WriteFile(p, badHdr, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := OpenRecover(p); !errors.Is(err, ErrInvalidMagic) {
		t.Fatalf("expected ErrInvalidMagic, got %v", err)
	}
}

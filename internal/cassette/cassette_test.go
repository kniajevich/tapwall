package cassette

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestCassetteRoundTrip10kAndSeek(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bench10k.twc")
	w, err := Create(path)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}

	const total = 10000
	for i := 0; i < total; i++ {
		meta := make([]byte, i%13) // exercises 8-byte alignment padding 0..7
		for j := range meta {
			meta[j] = byte('a' + (j % 26))
		}
		payload := make([]byte, (i%17)+1)
		for j := range payload {
			payload[j] = byte((i + j) & 0xFF)
		}
		info, err := w.Append(EventInput{
			Flags:    FlagDirOut | (AdapterJSONL << AdapterShift),
			ParentID: uint64(i),
			Source:   SourceStdout,
			Op:       OpJSONLMsg,
			Meta:     meta,
			Payload:  payload,
			TsMonoNs: uint64((i + 1) * 1000),
		})
		if err != nil {
			t.Fatalf("Append %d: %v", i, err)
		}
		if info.Seq != uint64(i+1) {
			t.Fatalf("expected seq %d, got %d", i+1, info.Seq)
		}
		if info.FileOffset%8 != 0 {
			t.Fatalf("record offset %d not 8-byte aligned", info.FileOffset)
		}
	}

	if err := w.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	r, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer r.Close()

	if r.Count() != total {
		t.Fatalf("expected count %d, got %d", total, r.Count())
	}

	// Verify O(1) Seq lookups.
	for _, seq := range []uint64{1, 2, 5000, 9999, 10000} {
		rec, err := r.ReadAtSeq(seq)
		if err != nil {
			t.Fatalf("ReadAtSeq(%d): %v", seq, err)
		}
		if rec.Seq != seq || rec.TsMonoNs != seq*1000 {
			t.Fatalf("unexpected record at seq %d: %+v", seq, rec.RecordHeader)
		}
		if sha256.Sum256(rec.Payload) != rec.PayloadHash {
			t.Fatalf("payload hash mismatch at seq %d", seq)
		}
	}

	if _, err := r.ReadAtSeq(0); !errors.Is(err, ErrOutOfRange) {
		t.Fatalf("expected ErrOutOfRange for seq 0, got %v", err)
	}
	if _, err := r.ReadAtSeq(total + 1); !errors.Is(err, ErrOutOfRange) {
		t.Fatalf("expected ErrOutOfRange for seq+1, got %v", err)
	}

	// Verify O(log N) SeekTime.
	seq, ok := r.SeekTime(5000*1000 - 1)
	if !ok || seq != 5000 {
		t.Fatalf("SeekTime expected seq=5000 ok=true, got seq=%d ok=%v", seq, ok)
	}
	if seq, ok := r.SeekTime(total*1000 + 1); ok || seq != 0 {
		t.Fatalf("SeekTime past end expected false, got seq=%d ok=%v", seq, ok)
	}

	// Concurrent reads under -race.
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(base uint64) {
			defer wg.Done()
			for k := uint64(0); k < 100; k++ {
				s := (base*100+k)%total + 1
				rec, err := r.ReadAtSeq(s)
				if err != nil || rec.Seq != s {
					t.Errorf("concurrent ReadAtSeq(%d) failed: err=%v", s, err)
					return
				}
			}
		}(uint64(g))
	}
	wg.Wait()
}

func TestCRC32CTamperDetection(t *testing.T) {
	srcPath := filepath.Join(t.TempDir(), "orig.twc")
	w, err := Create(srcPath)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	info, err := w.Append(EventInput{
		Source:   SourceHTTPClient,
		Op:       OpHTTPReq,
		Meta:     []byte(`{"method":"POST"}`),
		Payload:  []byte("hello-tapwall-payload"),
		TsMonoNs: 42,
	})
	if err != nil {
		t.Fatalf("Append: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	origBytes, err := os.ReadFile(srcPath)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}

	// 1. Corrupt FileHeader byte -> Open must fail with ErrCorruptCRC.
	f1 := filepath.Join(t.TempDir(), "bad_hdr.twc")
	corrupt := append([]byte(nil), origBytes...)
	corrupt[0x10] ^= 0x01
	if err := os.WriteFile(f1, corrupt, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(f1); !errors.Is(err, ErrCorruptCRC) {
		t.Fatalf("bad header expected ErrCorruptCRC, got %v", err)
	}

	// 2. Corrupt Footer byte -> Open must fail with ErrCorruptCRC.
	f2 := filepath.Join(t.TempDir(), "bad_ftr.twc")
	corrupt = append([]byte(nil), origBytes...)
	corrupt[len(corrupt)-6] ^= 0x01
	if err := os.WriteFile(f2, corrupt, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(f2); !errors.Is(err, ErrCorruptCRC) {
		t.Fatalf("bad footer expected ErrCorruptCRC, got %v", err)
	}

	// 3. Corrupt Payload byte -> ReadAtSeq must fail with ErrCorruptCRC.
	f3 := filepath.Join(t.TempDir(), "bad_payload.twc")
	corrupt = append([]byte(nil), origBytes...)
	payloadByteOff := info.FileOffset + RecordHeaderSize + uint64(len(`{"method":"POST"}`)) + 3
	corrupt[payloadByteOff] ^= 0x80
	if err := os.WriteFile(f3, corrupt, 0o600); err != nil {
		t.Fatal(err)
	}
	r, err := Open(f3)
	if err != nil {
		t.Fatalf("Open for bad payload: %v", err)
	}
	defer r.Close()
	if _, err := r.ReadAtSeq(1); !errors.Is(err, ErrCorruptCRC) {
		t.Fatalf("bad payload expected ErrCorruptCRC, got %v", err)
	}
}

func TestEmptyPayloadAndUnsealedError(t *testing.T) {
	path := filepath.Join(t.TempDir(), "unsealed.twc")
	w, err := Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Append(EventInput{Source: SourceStdin, Op: OpIOChunk, TsMonoNs: 1}); err != nil {
		t.Fatal(err)
	}
	if err := w.Sync(); err != nil {
		t.Fatal(err)
	}
	// Simulate open before Close (unsealed).
	if _, err := Open(path); !errors.Is(err, ErrUnsealed) {
		t.Fatalf("expected ErrUnsealed, got %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	r, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	rec, err := r.ReadAtSeq(1)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(rec.Payload, nil) || len(rec.Meta) != 0 {
		t.Fatalf("expected empty meta/payload")
	}
}

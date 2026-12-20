package cassette

import (
	"bufio"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"os"
	"sync"
	"time"
)

var ErrWriterClosed = errors.New("cassette: writer is closed")

var zeroPad [8]byte

type EventInput struct {
	Flags    uint32
	ParentID uint64
	Source   uint16
	Op       uint16
	Meta     []byte
	Payload  []byte
	TsMonoNs uint64 // If 0, Writer computes monotonic elapsed time since creation.
}

type RecordInfo struct {
	Seq         uint64
	EventID     uint64
	TsMonoNs    uint64
	FileOffset  uint64
	PayloadHash [32]byte
}

type Writer struct {
	mu        sync.Mutex
	f         *os.File
	bw        *bufio.Writer
	header    FileHeader
	startTime time.Time
	offset    uint64
	seq       uint64
	lastTs    uint64
	entries   []IndexEntry
	closed    bool
}

func Create(path string) (*Writer, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open cassette for write: %w", err)
	}

	var saltBuf [4]byte
	if _, err := rand.Read(saltBuf[:]); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("generate session salt: %w", err)
	}

	now := time.Now()
	hdr := FileHeader{
		Magic:         MagicFile,
		VersionMajor:  VersionMajor,
		VersionMinor:  VersionMinor,
		SessionSalt:   binary.LittleEndian.Uint32(saltBuf[:]),
		CreatedUnixNs: uint64(now.UTC().UnixNano()),
	}
	var hdrBuf [FileHeaderSize]byte
	EncodeFileHeader(&hdrBuf, hdr)

	if _, err := f.Write(hdrBuf[:]); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("write cassette header: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("sync cassette header: %w", err)
	}

	return &Writer{
		f:         f,
		bw:        bufio.NewWriterSize(f, 64*1024),
		header:    hdr,
		startTime: now,
		offset:    FileHeaderSize,
	}, nil
}

func (w *Writer) Append(in EventInput) (RecordInfo, error) {
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.closed {
		return RecordInfo{}, ErrWriterClosed
	}
	if uint64(len(in.Meta)) > math.MaxUint32 || uint64(len(in.Payload)) > math.MaxUint32 {
		return RecordInfo{}, ErrInvalidLayout
	}

	w.seq++
	ts := in.TsMonoNs
	if ts == 0 {
		d := time.Since(w.startTime)
		if d > 0 {
			ts = uint64(d.Nanoseconds())
		}
	}
	if ts < w.lastTs {
		ts = w.lastTs
	}
	w.lastTs = ts

	if in.Flags&FlagRedacted != 0 {
		w.header.FileFlags |= FileFlagHasRedacted
	}

	eventID := (uint64(w.header.SessionSalt) << 32) | (w.seq & 0xFFFFFFFF)
	payloadHash := sha256.Sum256(in.Payload)
	recOff := w.offset

	rh := RecordHeader{
		Magic:       MagicRecord,
		Flags:       in.Flags,
		Seq:         w.seq,
		TsMonoNs:    ts,
		EventID:     eventID,
		ParentID:    in.ParentID,
		Source:      in.Source,
		Op:          in.Op,
		MetaLen:     uint32(len(in.Meta)),
		PayloadLen:  uint32(len(in.Payload)),
		PayloadHash: payloadHash,
	}
	var hdrBuf [RecordHeaderSize]byte
	EncodeRecordHeader(&hdrBuf, rh, in.Meta, in.Payload)

	if _, err := w.bw.Write(hdrBuf[:]); err != nil {
		return RecordInfo{}, fmt.Errorf("write record header: %w", err)
	}
	if len(in.Meta) > 0 {
		if _, err := w.bw.Write(in.Meta); err != nil {
			return RecordInfo{}, fmt.Errorf("write record meta: %w", err)
		}
	}
	if len(in.Payload) > 0 {
		if _, err := w.bw.Write(in.Payload); err != nil {
			return RecordInfo{}, fmt.Errorf("write record payload: %w", err)
		}
	}
	pad := padLen8(len(in.Meta) + len(in.Payload))
	if pad > 0 {
		if _, err := w.bw.Write(zeroPad[:pad]); err != nil {
			return RecordInfo{}, fmt.Errorf("write record padding: %w", err)
		}
	}

	w.offset += uint64(RecordHeaderSize + len(in.Meta) + len(in.Payload) + pad)
	w.entries = append(w.entries, IndexEntry{
		Seq:        w.seq,
		TsMonoNs:   ts,
		FileOffset: recOff,
	})

	return RecordInfo{
		Seq:         w.seq,
		EventID:     eventID,
		TsMonoNs:    ts,
		FileOffset:  recOff,
		PayloadHash: payloadHash,
	}, nil
}

func (w *Writer) Sync() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return ErrWriterClosed
	}
	if err := w.bw.Flush(); err != nil {
		return err
	}
	return w.f.Sync()
}

func (w *Writer) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return nil
	}
	w.closed = true

	indexOffset := w.offset
	var idxHdr [IndexHeaderSize]byte
	EncodeIndexHeader(&idxHdr, uint64(len(w.entries)))
	idxCRC := UpdateCRC32C(0, idxHdr[:])

	if _, err := w.bw.Write(idxHdr[:]); err != nil {
		_ = w.f.Close()
		return fmt.Errorf("write index header: %w", err)
	}

	var entryBuf [IndexEntrySize]byte
	for _, e := range w.entries {
		EncodeIndexEntry(&entryBuf, e)
		idxCRC = UpdateCRC32C(idxCRC, entryBuf[:])
		if _, err := w.bw.Write(entryBuf[:]); err != nil {
			_ = w.f.Close()
			return fmt.Errorf("write index entry: %w", err)
		}
	}

	var ftrBuf [FooterSize]byte
	EncodeFooter(&ftrBuf, Footer{
		IndexOffset: indexOffset,
		RecordCount: uint64(len(w.entries)),
		IndexCRC32C: idxCRC,
	})
	if _, err := w.bw.Write(ftrBuf[:]); err != nil {
		_ = w.f.Close()
		return fmt.Errorf("write footer: %w", err)
	}
	if err := w.bw.Flush(); err != nil {
		_ = w.f.Close()
		return fmt.Errorf("flush cassette: %w", err)
	}

	w.header.FileFlags |= FileFlagSealed
	w.header.IndexOffset = indexOffset
	w.header.RecordCount = uint64(len(w.entries))
	var fileHdrBuf [FileHeaderSize]byte
	EncodeFileHeader(&fileHdrBuf, w.header)
	if _, err := w.f.WriteAt(fileHdrBuf[:], 0); err != nil {
		_ = w.f.Close()
		return fmt.Errorf("seal cassette header: %w", err)
	}
	if err := w.f.Sync(); err != nil {
		_ = w.f.Close()
		return fmt.Errorf("sync cassette: %w", err)
	}
	return w.f.Close()
}

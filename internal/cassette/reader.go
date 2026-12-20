package cassette

import (
	"fmt"
	"io"
	"os"
	"sort"
)

type Reader struct {
	f       *os.File
	header  FileHeader
	entries []IndexEntry
	dataEnd uint64
}

func Open(path string) (*Reader, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open cassette: %w", err)
	}
	stat, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("stat cassette: %w", err)
	}
	fileSize := uint64(stat.Size())
	if fileSize < FileHeaderSize {
		_ = f.Close()
		return nil, ErrInvalidLayout
	}

	var hdrBuf [FileHeaderSize]byte
	if err := readExactAt(f, hdrBuf[:], 0); err != nil {
		_ = f.Close()
		return nil, err
	}
	hdr, err := DecodeFileHeader(&hdrBuf)
	if err != nil {
		_ = f.Close()
		return nil, err
	}

	if hdr.FileFlags&FileFlagSealed == 0 || hdr.IndexOffset == 0 {
		_ = f.Close()
		return nil, ErrUnsealed
	}
	if fileSize < FileHeaderSize+FooterSize {
		_ = f.Close()
		return nil, ErrUnsealed
	}

	var ftrBuf [FooterSize]byte
	if err := readExactAt(f, ftrBuf[:], int64(fileSize-FooterSize)); err != nil {
		_ = f.Close()
		return nil, err
	}
	ftr, err := DecodeFooter(&ftrBuf)
	if err != nil {
		_ = f.Close()
		return nil, err
	}

	if ftr.IndexOffset != hdr.IndexOffset || ftr.RecordCount != hdr.RecordCount {
		_ = f.Close()
		return nil, ErrInvalidLayout
	}
	if ftr.IndexOffset < FileHeaderSize {
		_ = f.Close()
		return nil, ErrInvalidLayout
	}
	expectedIdxBytes := uint64(IndexHeaderSize) + ftr.RecordCount*uint64(IndexEntrySize)
	if ftr.IndexOffset+expectedIdxBytes+FooterSize != fileSize {
		_ = f.Close()
		return nil, ErrInvalidLayout
	}

	idxBuf := make([]byte, expectedIdxBytes)
	if err := readExactAt(f, idxBuf, int64(ftr.IndexOffset)); err != nil {
		_ = f.Close()
		return nil, err
	}
	if CRC32C(idxBuf) != ftr.IndexCRC32C {
		_ = f.Close()
		return nil, ErrCorruptCRC
	}

	var idxHdrBuf [IndexHeaderSize]byte
	copy(idxHdrBuf[:], idxBuf[:IndexHeaderSize])
	entryCount, err := DecodeIndexHeader(&idxHdrBuf)
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if entryCount != ftr.RecordCount {
		_ = f.Close()
		return nil, ErrInvalidLayout
	}

	entries := make([]IndexEntry, entryCount)
	var entryBuf [IndexEntrySize]byte
	for i := uint64(0); i < entryCount; i++ {
		start := IndexHeaderSize + i*IndexEntrySize
		copy(entryBuf[:], idxBuf[start:start+IndexEntrySize])
		entries[i] = DecodeIndexEntry(&entryBuf)
	}

	return &Reader{
		f:       f,
		header:  hdr,
		entries: entries,
		dataEnd: ftr.IndexOffset,
	}, nil
}

func (r *Reader) Header() FileHeader {
	return r.header
}

func (r *Reader) Count() uint64 {
	return uint64(len(r.entries))
}

func (r *Reader) Entries() []IndexEntry {
	out := make([]IndexEntry, len(r.entries))
	copy(out, r.entries)
	return out
}

// ReadAtSeq performs O(1) lookup for dense 1-based sequences.
func (r *Reader) ReadAtSeq(seq uint64) (*Record, error) {
	if seq == 0 || seq > uint64(len(r.entries)) {
		return nil, ErrOutOfRange
	}
	entry := r.entries[seq-1]
	if entry.Seq != seq {
		idx := sort.Search(len(r.entries), func(i int) bool {
			return r.entries[i].Seq >= seq
		})
		if idx >= len(r.entries) || r.entries[idx].Seq != seq {
			return nil, ErrOutOfRange
		}
		entry = r.entries[idx]
	}
	return r.readRecordAt(entry.FileOffset)
}

// SeekTime returns the first sequence number with TsMonoNs >= target using O(log N) binary search.
func (r *Reader) SeekTime(tsMonoNs uint64) (uint64, bool) {
	idx := sort.Search(len(r.entries), func(i int) bool {
		return r.entries[i].TsMonoNs >= tsMonoNs
	})
	if idx >= len(r.entries) {
		return 0, false
	}
	return r.entries[idx].Seq, true
}

func (r *Reader) Iter(fn func(*Record) error) error {
	for _, e := range r.entries {
		rec, err := r.readRecordAt(e.FileOffset)
		if err != nil {
			return err
		}
		if err := fn(rec); err != nil {
			return err
		}
	}
	return nil
}

func (r *Reader) readRecordAt(offset uint64) (*Record, error) {
	if offset < FileHeaderSize || offset+RecordHeaderSize > r.dataEnd {
		return nil, ErrInvalidLayout
	}
	var hdrBuf [RecordHeaderSize]byte
	if err := readExactAt(r.f, hdrBuf[:], int64(offset)); err != nil {
		return nil, err
	}
	rh, err := DecodeRecordHeader(&hdrBuf)
	if err != nil {
		return nil, err
	}

	bodyLen := uint64(rh.MetaLen) + uint64(rh.PayloadLen)
	if offset+RecordHeaderSize+bodyLen > r.dataEnd {
		return nil, ErrInvalidLayout
	}

	var meta, payload []byte
	if bodyLen > 0 {
		body := make([]byte, bodyLen)
		if err := readExactAt(r.f, body, int64(offset+RecordHeaderSize)); err != nil {
			return nil, err
		}
		if rh.MetaLen > 0 {
			meta = body[:rh.MetaLen]
		}
		if rh.PayloadLen > 0 {
			payload = body[rh.MetaLen:]
		}
	}

	crc := UpdateCRC32C(0, hdrBuf[0x00:0x54])
	crc = UpdateCRC32C(crc, meta)
	crc = UpdateCRC32C(crc, payload)
	if crc != rh.RecordCRC32C {
		return nil, ErrCorruptCRC
	}

	return &Record{
		RecordHeader: rh,
		Meta:         meta,
		Payload:      payload,
	},
		nil
}

func (r *Reader) Close() error {
	return r.f.Close()
}

func readExactAt(f *os.File, buf []byte, off int64) error {
	n, err := f.ReadAt(buf, off)
	if err != nil {
		return err
	}
	if n != len(buf) {
		return io.ErrUnexpectedEOF
	}
	return nil
}

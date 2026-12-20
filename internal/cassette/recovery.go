package cassette

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
)

type RecoveryReport struct {
	Recovered      bool
	ValidRecords   uint64
	LastValidBytes uint64
	TruncatedBytes uint64
	Reason         string
}

// OpenRecover opens a sealed cassette normally, or linearly scans and recovers
// all intact CRC32C-verified records if the file was left unsealed or torn by a crash.
func OpenRecover(path string) (*Reader, RecoveryReport, error) {
	r, err := Open(path)
	if err == nil {
		return r, RecoveryReport{
			Recovered:    false,
			ValidRecords: r.Count(),
		}, nil
	}
	if !isRecoverableOpenErr(err) {
		return nil, RecoveryReport{}, err
	}

	f, hdr, entries, report, scanErr := scanRecoverable(path, err.Error())
	if scanErr != nil {
		return nil, RecoveryReport{}, scanErr
	}
	report.Recovered = true
	return &Reader{
		f:       f,
		header:  hdr,
		entries: entries,
		dataEnd: report.LastValidBytes,
	}, report, nil
}

// Repair truncates any torn tail on an unsealed/crashed cassette and writes a valid
// index, footer, and sealed file header so strict Open succeeds.
func Repair(path string) (RecoveryReport, error) {
	if r, err := Open(path); err == nil {
		count := r.Count()
		_ = r.Close()
		return RecoveryReport{
			Recovered:    false,
			ValidRecords: count,
		}, nil
	} else if !isRecoverableOpenErr(err) {
		return RecoveryReport{}, err
	}

	f, hdr, entries, report, scanErr := scanRecoverable(path, "repair")
	if scanErr != nil {
		return RecoveryReport{}, scanErr
	}
	_ = f.Close()

	rw, err := os.OpenFile(path, os.O_RDWR, 0o600)
	if err != nil {
		return RecoveryReport{}, fmt.Errorf("open cassette for repair: %w", err)
	}
	if err := rw.Truncate(int64(report.LastValidBytes)); err != nil {
		_ = rw.Close()
		return RecoveryReport{}, fmt.Errorf("truncate torn tail: %w", err)
	}

	pad := padLen8(int(report.LastValidBytes & 7))
	indexOffset := report.LastValidBytes + uint64(pad)

	if _, err := rw.Seek(int64(report.LastValidBytes), io.SeekStart); err != nil {
		_ = rw.Close()
		return RecoveryReport{}, fmt.Errorf("seek to repair offset: %w", err)
	}

	bw := bufio.NewWriterSize(rw, 64*1024)
	if pad > 0 {
		if _, err := bw.Write(zeroPad[:pad]); err != nil {
			_ = rw.Close()
			return RecoveryReport{}, fmt.Errorf("write repair padding: %w", err)
		}
	}

	var idxHdr [IndexHeaderSize]byte
	EncodeIndexHeader(&idxHdr, uint64(len(entries)))
	idxCRC := UpdateCRC32C(0, idxHdr[:])
	if _, err := bw.Write(idxHdr[:]); err != nil {
		_ = rw.Close()
		return RecoveryReport{}, fmt.Errorf("write repair index header: %w", err)
	}

	var entryBuf [IndexEntrySize]byte
	for _, e := range entries {
		EncodeIndexEntry(&entryBuf, e)
		idxCRC = UpdateCRC32C(idxCRC, entryBuf[:])
		if _, err := bw.Write(entryBuf[:]); err != nil {
			_ = rw.Close()
			return RecoveryReport{}, fmt.Errorf("write repair index entry: %w", err)
		}
	}

	var ftrBuf [FooterSize]byte
	EncodeFooter(&ftrBuf, Footer{
		IndexOffset: indexOffset,
		RecordCount: uint64(len(entries)),
		IndexCRC32C: idxCRC,
	})
	if _, err := bw.Write(ftrBuf[:]); err != nil {
		_ = rw.Close()
		return RecoveryReport{}, fmt.Errorf("write repair footer: %w", err)
	}
	if err := bw.Flush(); err != nil {
		_ = rw.Close()
		return RecoveryReport{}, fmt.Errorf("flush repair: %w", err)
	}

	hdr.FileFlags |= FileFlagSealed
	hdr.IndexOffset = indexOffset
	hdr.RecordCount = uint64(len(entries))
	var fileHdrBuf [FileHeaderSize]byte
	EncodeFileHeader(&fileHdrBuf, hdr)
	if _, err := rw.WriteAt(fileHdrBuf[:], 0); err != nil {
		_ = rw.Close()
		return RecoveryReport{}, fmt.Errorf("seal repaired header: %w", err)
	}
	if err := rw.Sync(); err != nil {
		_ = rw.Close()
		return RecoveryReport{}, fmt.Errorf("sync repaired cassette: %w", err)
	}
	if err := rw.Close(); err != nil {
		return RecoveryReport{}, err
	}

	report.Recovered = true
	return report, nil
}

func isRecoverableOpenErr(err error) bool {
	return errors.Is(err, ErrUnsealed) ||
		errors.Is(err, ErrInvalidLayout) ||
		errors.Is(err, ErrCorruptCRC) ||
		errors.Is(err, ErrInvalidMagic) ||
		errors.Is(err, io.EOF) ||
		errors.Is(err, io.ErrUnexpectedEOF)
}

func scanRecoverable(path, reason string) (*os.File, FileHeader, []IndexEntry, RecoveryReport, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, FileHeader{}, nil, RecoveryReport{}, fmt.Errorf("open cassette for recovery: %w", err)
	}
	stat, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, FileHeader{}, nil, RecoveryReport{}, fmt.Errorf("stat cassette: %w", err)
	}
	fileSize := uint64(stat.Size())
	if fileSize < FileHeaderSize {
		_ = f.Close()
		return nil, FileHeader{}, nil, RecoveryReport{}, ErrInvalidLayout
	}

	var hdrBuf [FileHeaderSize]byte
	if err := readExactAt(f, hdrBuf[:], 0); err != nil {
		_ = f.Close()
		return nil, FileHeader{}, nil, RecoveryReport{}, err
	}
	hdr, err := DecodeFileHeader(&hdrBuf)
	if err != nil {
		_ = f.Close()
		return nil, FileHeader{}, nil, RecoveryReport{}, err
	}

	var entries []IndexEntry
	offset := uint64(FileHeaderSize)
	lastValidEnd := uint64(FileHeaderSize)

	for offset+RecordHeaderSize <= fileSize {
		var recHdrBuf [RecordHeaderSize]byte
		if err := readExactAt(f, recHdrBuf[:], int64(offset)); err != nil {
			break
		}
		rh, err := DecodeRecordHeader(&recHdrBuf)
		if err != nil {
			break
		}
		if rh.Seq != uint64(len(entries))+1 {
			break
		}

		bodyLen := uint64(rh.MetaLen) + uint64(rh.PayloadLen)
		if bodyLen > fileSize-(offset+RecordHeaderSize) {
			break
		}

		var meta, payload []byte
		if bodyLen > 0 {
			body := make([]byte, bodyLen)
			if err := readExactAt(f, body, int64(offset+RecordHeaderSize)); err != nil {
				break
			}
			if rh.MetaLen > 0 {
				meta = body[:rh.MetaLen]
			}
			if rh.PayloadLen > 0 {
				payload = body[rh.MetaLen:]
			}
		}

		crc := UpdateCRC32C(0, recHdrBuf[0x00:0x54])
		crc = UpdateCRC32C(crc, meta)
		crc = UpdateCRC32C(crc, payload)
		if crc != rh.RecordCRC32C {
			break
		}

		entries = append(entries, IndexEntry{
			Seq:        rh.Seq,
			TsMonoNs:   rh.TsMonoNs,
			FileOffset: offset,
		})

		recEnd := offset + RecordHeaderSize + bodyLen
		pad := uint64(padLen8(int(bodyLen)))
		if recEnd+pad > fileSize {
			// Record payload and CRC are complete; EOF happened inside alignment padding.
			lastValidEnd = recEnd
			break
		}
		offset = recEnd + pad
		lastValidEnd = offset
	}

	report := RecoveryReport{
		ValidRecords:   uint64(len(entries)),
		LastValidBytes: lastValidEnd,
		TruncatedBytes: fileSize - lastValidEnd,
		Reason:         reason,
	}
	return f, hdr, entries, report, nil
}

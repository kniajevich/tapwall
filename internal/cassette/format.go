package cassette

import (
	"encoding/binary"
	"errors"
	"hash/crc32"
)

const (
	FileHeaderSize   = 64
	RecordHeaderSize = 88
	IndexHeaderSize  = 16
	IndexEntrySize   = 24
	FooterSize       = 32

	VersionMajor uint16 = 1
	VersionMinor uint16 = 0
)

var (
	MagicFile   = [4]byte{'T', 'W', 'C', '1'}
	MagicRecord = [4]byte{'T', 'W', 'R', 'E'}
	MagicIndex  = [4]byte{'T', 'W', 'I', 'X'}
	MagicFooter = [4]byte{'T', 'W', 'F', 'E'}
)

// File flags.
const (
	FileFlagSealed      uint32 = 1 << 0
	FileFlagHasRedacted uint32 = 1 << 1
)

// Record flags.
const (
	FlagDirOut      uint32 = 1 << 0
	FlagNoise       uint32 = 1 << 1
	FlagFWWarn      uint32 = 1 << 2
	FlagFWBlock     uint32 = 1 << 3
	FlagRedacted    uint32 = 1 << 4
	FlagSecretFound uint32 = 1 << 5

	AdapterShift uint32 = 8
	AdapterMask  uint32 = 0xF << AdapterShift
)

// Adapter IDs stored in RecordHeader.Flags bits 8..11.
const (
	AdapterUnknown uint32 = 0
	AdapterStdio   uint32 = 1
	AdapterHTTP    uint32 = 2
	AdapterJSONL   uint32 = 3
	AdapterBinary  uint32 = 4
)

// Source values.
const (
	SourceUnknown      uint16 = 0
	SourceStdin        uint16 = 1
	SourceStdout       uint16 = 2
	SourceStderr       uint16 = 3
	SourceHTTPClient   uint16 = 4
	SourceHTTPUpstream uint16 = 5
	SourceRawPipe      uint16 = 6
)

// Op values.
const (
	OpUnknown  uint16 = 0
	OpIOChunk  uint16 = 1
	OpHTTPReq  uint16 = 2
	OpHTTPResp uint16 = 3
	OpJSONLMsg uint16 = 4
	OpBinFrame uint16 = 5
	OpFWAlert  uint16 = 6
)

var (
	ErrInvalidMagic       = errors.New("cassette: invalid magic")
	ErrUnsupportedVersion = errors.New("cassette: unsupported format version")
	ErrCorruptCRC         = errors.New("cassette: CRC32C mismatch")
	ErrUnsealed           = errors.New("cassette: file is unsealed or truncated")
	ErrInvalidLayout      = errors.New("cassette: invalid offset or size")
	ErrOutOfRange         = errors.New("cassette: sequence out of range")
)

var crc32cTable = crc32.MakeTable(crc32.Castagnoli)

func CRC32C(data []byte) uint32 {
	return crc32.Checksum(data, crc32cTable)
}

func UpdateCRC32C(crc uint32, data []byte) uint32 {
	if len(data) == 0 {
		return crc
	}
	return crc32.Update(crc, crc32cTable, data)
}

func padLen8(n int) int {
	rem := n & 7
	if rem == 0 {
		return 0
	}
	return 8 - rem
}

type FileHeader struct {
	Magic         [4]byte
	VersionMajor  uint16
	VersionMinor  uint16
	FileFlags     uint32
	SessionSalt   uint32
	CreatedUnixNs uint64
	IndexOffset   uint64
	RecordCount   uint64
	HeaderCRC32C  uint32
}

func EncodeFileHeader(dst *[FileHeaderSize]byte, h FileHeader) {
	*dst = [FileHeaderSize]byte{}
	copy(dst[0x00:0x04], h.Magic[:])
	binary.LittleEndian.PutUint16(dst[0x04:0x06], h.VersionMajor)
	binary.LittleEndian.PutUint16(dst[0x06:0x08], h.VersionMinor)
	binary.LittleEndian.PutUint32(dst[0x08:0x0C], h.FileFlags)
	binary.LittleEndian.PutUint32(dst[0x0C:0x10], h.SessionSalt)
	binary.LittleEndian.PutUint64(dst[0x10:0x18], h.CreatedUnixNs)
	binary.LittleEndian.PutUint64(dst[0x18:0x20], h.IndexOffset)
	binary.LittleEndian.PutUint64(dst[0x20:0x28], h.RecordCount)
	crc := CRC32C(dst[0x00:0x3C])
	binary.LittleEndian.PutUint32(dst[0x3C:0x40], crc)
}

func DecodeFileHeader(src *[FileHeaderSize]byte) (FileHeader, error) {
	var h FileHeader
	copy(h.Magic[:], src[0x00:0x04])
	if h.Magic != MagicFile {
		return h, ErrInvalidMagic
	}
	h.VersionMajor = binary.LittleEndian.Uint16(src[0x04:0x06])
	h.VersionMinor = binary.LittleEndian.Uint16(src[0x06:0x08])
	if h.VersionMajor != VersionMajor {
		return h, ErrUnsupportedVersion
	}
	h.FileFlags = binary.LittleEndian.Uint32(src[0x08:0x0C])
	h.SessionSalt = binary.LittleEndian.Uint32(src[0x0C:0x10])
	h.CreatedUnixNs = binary.LittleEndian.Uint64(src[0x10:0x18])
	h.IndexOffset = binary.LittleEndian.Uint64(src[0x18:0x20])
	h.RecordCount = binary.LittleEndian.Uint64(src[0x20:0x28])
	h.HeaderCRC32C = binary.LittleEndian.Uint32(src[0x3C:0x40])
	if CRC32C(src[0x00:0x3C]) != h.HeaderCRC32C {
		return h, ErrCorruptCRC
	}
	return h, nil
}

type RecordHeader struct {
	Magic        [4]byte
	Flags        uint32
	Seq          uint64
	TsMonoNs     uint64
	EventID      uint64
	ParentID     uint64
	Source       uint16
	Op           uint16
	MetaLen      uint32
	PayloadLen   uint32
	PayloadHash  [32]byte
	RecordCRC32C uint32
}

func EncodeRecordHeader(dst *[RecordHeaderSize]byte, h RecordHeader, meta, payload []byte) {
	copy(dst[0x00:0x04], MagicRecord[:])
	binary.LittleEndian.PutUint32(dst[0x04:0x08], h.Flags)
	binary.LittleEndian.PutUint64(dst[0x08:0x10], h.Seq)
	binary.LittleEndian.PutUint64(dst[0x10:0x18], h.TsMonoNs)
	binary.LittleEndian.PutUint64(dst[0x18:0x20], h.EventID)
	binary.LittleEndian.PutUint64(dst[0x20:0x28], h.ParentID)
	binary.LittleEndian.PutUint16(dst[0x28:0x2A], h.Source)
	binary.LittleEndian.PutUint16(dst[0x2A:0x2C], h.Op)
	binary.LittleEndian.PutUint32(dst[0x2C:0x30], h.MetaLen)
	binary.LittleEndian.PutUint32(dst[0x30:0x34], h.PayloadLen)
	copy(dst[0x34:0x54], h.PayloadHash[:])
	crc := UpdateCRC32C(0, dst[0x00:0x54])
	crc = UpdateCRC32C(crc, meta)
	crc = UpdateCRC32C(crc, payload)
	binary.LittleEndian.PutUint32(dst[0x54:0x58], crc)
}

func DecodeRecordHeader(src *[RecordHeaderSize]byte) (RecordHeader, error) {
	var h RecordHeader
	copy(h.Magic[:], src[0x00:0x04])
	if h.Magic != MagicRecord {
		return h, ErrInvalidMagic
	}
	h.Flags = binary.LittleEndian.Uint32(src[0x04:0x08])
	h.Seq = binary.LittleEndian.Uint64(src[0x08:0x10])
	h.TsMonoNs = binary.LittleEndian.Uint64(src[0x10:0x18])
	h.EventID = binary.LittleEndian.Uint64(src[0x18:0x20])
	h.ParentID = binary.LittleEndian.Uint64(src[0x20:0x28])
	h.Source = binary.LittleEndian.Uint16(src[0x28:0x2A])
	h.Op = binary.LittleEndian.Uint16(src[0x2A:0x2C])
	h.MetaLen = binary.LittleEndian.Uint32(src[0x2C:0x30])
	h.PayloadLen = binary.LittleEndian.Uint32(src[0x30:0x34])
	copy(h.PayloadHash[:], src[0x34:0x54])
	h.RecordCRC32C = binary.LittleEndian.Uint32(src[0x54:0x58])
	return h, nil
}

type Record struct {
	RecordHeader
	Meta    []byte
	Payload []byte
}

type IndexEntry struct {
	Seq        uint64
	TsMonoNs   uint64
	FileOffset uint64
}

func EncodeIndexHeader(dst *[IndexHeaderSize]byte, count uint64) {
	*dst = [IndexHeaderSize]byte{}
	copy(dst[0x00:0x04], MagicIndex[:])
	binary.LittleEndian.PutUint64(dst[0x08:0x10], count)
}

func DecodeIndexHeader(src *[IndexHeaderSize]byte) (uint64, error) {
	if [4]byte(src[0x00:0x04]) != MagicIndex {
		return 0, ErrInvalidMagic
	}
	return binary.LittleEndian.Uint64(src[0x08:0x10]), nil
}

func EncodeIndexEntry(dst *[IndexEntrySize]byte, e IndexEntry) {
	binary.LittleEndian.PutUint64(dst[0x00:0x08], e.Seq)
	binary.LittleEndian.PutUint64(dst[0x08:0x10], e.TsMonoNs)
	binary.LittleEndian.PutUint64(dst[0x10:0x18], e.FileOffset)
}

func DecodeIndexEntry(src *[IndexEntrySize]byte) IndexEntry {
	return IndexEntry{
		Seq:        binary.LittleEndian.Uint64(src[0x00:0x08]),
		TsMonoNs:   binary.LittleEndian.Uint64(src[0x08:0x10]),
		FileOffset: binary.LittleEndian.Uint64(src[0x10:0x18]),
	}
}

type Footer struct {
	IndexOffset  uint64
	RecordCount  uint64
	IndexCRC32C  uint32
	Magic        [4]byte
	FooterCRC32C uint32
}

func EncodeFooter(dst *[FooterSize]byte, f Footer) {
	*dst = [FooterSize]byte{}
	binary.LittleEndian.PutUint64(dst[0x00:0x08], f.IndexOffset)
	binary.LittleEndian.PutUint64(dst[0x08:0x10], f.RecordCount)
	binary.LittleEndian.PutUint32(dst[0x10:0x14], f.IndexCRC32C)
	copy(dst[0x14:0x18], MagicFooter[:])
	crc := CRC32C(dst[0x00:0x1C])
	binary.LittleEndian.PutUint32(dst[0x1C:0x20], crc)
}

func DecodeFooter(src *[FooterSize]byte) (Footer, error) {
	var f Footer
	copy(f.Magic[:], src[0x14:0x18])
	if f.Magic != MagicFooter {
		return f, ErrInvalidMagic
	}
	f.IndexOffset = binary.LittleEndian.Uint64(src[0x00:0x08])
	f.RecordCount = binary.LittleEndian.Uint64(src[0x08:0x10])
	f.IndexCRC32C = binary.LittleEndian.Uint32(src[0x10:0x14])
	f.FooterCRC32C = binary.LittleEndian.Uint32(src[0x1C:0x20])
	if CRC32C(src[0x00:0x1C]) != f.FooterCRC32C {
		return f, ErrCorruptCRC
	}
	return f, nil
}

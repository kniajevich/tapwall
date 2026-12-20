package engine

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/kniajevich/tapwall/internal/cassette"
)

type InspectRecord struct {
	Seq      uint64 `json:"seq"`
	TsMs     uint64 `json:"ts_ms"`
	EventID  uint64 `json:"event_id"`
	ParentID uint64 `json:"parent_id"`
	Source   string `json:"source"`
	Op       string `json:"op"`
	Flags    string `json:"flags"`
	Bytes    uint32 `json:"bytes"`
	Hash     string `json:"hash"`
	Preview  string `json:"preview"`
}

type InspectOutput struct {
	Version        string          `json:"version"`
	Records        uint64          `json:"records"`
	Recovered      bool            `json:"recovered"`
	TruncatedBytes uint64          `json:"truncated_bytes,omitempty"`
	Timeline       []InspectRecord `json:"timeline"`
}

func RunInspect(path string, out io.Writer, asJSON bool) error {
	r, rep, err := cassette.OpenRecover(path)
	if err != nil {
		return err
	}
	defer r.Close()

	hdr := r.Header()
	var timeline []InspectRecord
	err = r.Iter(func(rec *cassette.Record) error {
		timeline = append(timeline, InspectRecord{
			Seq:      rec.Seq,
			TsMs:     rec.TsMonoNs / 1_000_000,
			EventID:  rec.EventID,
			ParentID: rec.ParentID,
			Source:   sourceName(rec.Source),
			Op:       opName(rec.Op),
			Flags:    formatFlags(rec.Flags),
			Bytes:    rec.PayloadLen,
			Hash:     hex.EncodeToString(rec.PayloadHash[:4]),
			Preview:  safePreview(rec.Payload),
		})
		return nil
	})
	if err != nil {
		return err
	}

	if asJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(InspectOutput{
			Version:        fmt.Sprintf("%d.%d", hdr.VersionMajor, hdr.VersionMinor),
			Records:        r.Count(),
			Recovered:      rep.Recovered,
			TruncatedBytes: rep.TruncatedBytes,
			Timeline:       timeline,
		})
	}

	_, _ = fmt.Fprintf(out, "cassette=%s version=%d.%d records=%d recovered=%v truncated_bytes=%d\n",
		path, hdr.VersionMajor, hdr.VersionMinor, r.Count(), rep.Recovered, rep.TruncatedBytes)
	_, _ = fmt.Fprintln(out, "SEQ\tTS_MS\tSOURCE\tOP\tPARENT\tFLAGS\tBYTES\tHASH\tPREVIEW")
	for _, item := range timeline {
		_, _ = fmt.Fprintf(out, "%d\t%d\t%s\t%s\t%d\t%s\t%d\t%s\t%s\n",
			item.Seq, item.TsMs, item.Source, item.Op, item.ParentID, item.Flags, item.Bytes, item.Hash, item.Preview)
	}
	return nil
}

func sourceName(s uint16) string {
	switch s {
	case cassette.SourceStdin:
		return "STDIN"
	case cassette.SourceStdout:
		return "STDOUT"
	case cassette.SourceStderr:
		return "STDERR"
	case cassette.SourceHTTPClient:
		return "HTTP_CLI"
	case cassette.SourceHTTPUpstream:
		return "HTTP_UP"
	case cassette.SourceRawPipe:
		return "RAW_PIPE"
	default:
		return fmt.Sprintf("SRC(%d)", s)
	}
}

func opName(op uint16) string {
	switch op {
	case cassette.OpIOChunk:
		return "IO_CHUNK"
	case cassette.OpHTTPReq:
		return "HTTP_REQ"
	case cassette.OpHTTPResp:
		return "HTTP_RESP"
	case cassette.OpJSONLMsg:
		return "JSONL_MSG"
	case cassette.OpBinFrame:
		return "BIN_FRAME"
	case cassette.OpFWAlert:
		return "FW_ALERT"
	default:
		return fmt.Sprintf("OP(%d)", op)
	}
}

func formatFlags(f uint32) string {
	var parts []string
	if f&cassette.FlagDirOut != 0 {
		parts = append(parts, "OUT")
	}
	if f&cassette.FlagNoise != 0 {
		parts = append(parts, "NOISE")
	}
	if f&cassette.FlagFWWarn != 0 {
		parts = append(parts, "WARN")
	}
	if f&cassette.FlagFWBlock != 0 {
		parts = append(parts, "BLOCK")
	}
	if f&cassette.FlagSecretFound != 0 {
		parts = append(parts, "SECRET")
	}
	if f&cassette.FlagRedacted != 0 {
		parts = append(parts, "REDACTED")
	}
	if len(parts) == 0 {
		return "-"
	}
	return strings.Join(parts, ",")
}

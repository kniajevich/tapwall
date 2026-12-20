# tapwall

**Adaptive zero-config LLM spend-cap & replay firewall** — a single static binary with **no Docker, no databases, no mandatory SDKs, and zero external Go dependencies**.

Wrap any AI agent, **MCP (`stdio` JSON-RPC) server**, CLI process, or HTTP/JSONL API stream to:
1. **Hard-cap LLM spend (`--cap 5.00`)**: exact integer token metering for 2026 OpenAI, Anthropic, Gemini & DeepSeek models, `402` pre-flight cutoff, and **mid-stream SSE abort** before your API bill blows up.
2. **Audit live** with 4 zero-config heuristic rules (`FW_LOOP`, `FW_SECRET`, `FW_DRIFT`, `FW_DANGER`).
3. **Record** into a crash-safe, single-file `.twc` cassette (CRC32C Castagnoli, O(1) seq seek, O(log N) time seek).
4. **Replay** byte-exact (`strict`) or offline-mocked (`mock` for both HTTP APIs and **MCP/JSON-RPC stdio servers**), and **diff** runs via linear-space Hirschberg LCS alignment.

---

## Install (1 Command)

```bash
go install github.com/kniajevich/tapwall/cmd/tapwall@latest
```

Or download a prebuilt static binary (`linux`, `darwin`, `android-arm64`) from [GitHub Releases](https://github.com/kniajevich/tapwall/releases), or build locally with `make build`.

---

## 1-Command Spend-Cap Kill-Switch (`tapwall guard`)

Put a hard `$5.00` kill-switch + loop detector + secret redactor in front of any OpenAI/Anthropic agent with zero code changes:

```bash
tapwall guard --cap 5.00 --max-calls 100 --listen 127.0.0.1:8787 --upstream https://api.openai.com \
  -- env OPENAI_BASE_URL=http://127.0.0.1:8787/v1 python3 agent.py
```

- Warns at **80%** of cap and cuts off with **`402 Payment Required`** (no SDK retry loops) at **100%**.
- Auto-injects `stream_options.include_usage=true` on `/chat/completions` and aborts runaway SSE streams mid-flight.
- Exposes `X-Tapwall-Spent-USD` and `X-Tapwall-Cap-USD` headers on every response.
- Writes no cassette files on disk unless `-o trace.twc` is passed.

---

## 1-Command WOW Demo (no API keys required)

```bash
tapwall record -o demo.twc --fw block --redact -- sh -c '
  echo "{\"step\":1,\"token\":\"sk-live-1234567890abcdef1234567890\"}"
  for i in 1 2 3 4 5 6; do echo "{\"tool\":\"search\",\"q\":\"same\"}"; done
'
tapwall inspect demo.twc
tapwall replay --mode strict demo.twc
```

---

## Core Usage Scenarios

### 1. Zero-SDK MCP / JSON-RPC `stdio` Record & Offline Mock Replay
```bash
# Record live MCP server calls
tapwall record -o mcp.twc -- npx -y @modelcontextprotocol/server-filesystem /tmp

# Replay offline as a drop-in MCP stdio server (rewrites incoming JSON-RPC ids automatically)
tapwall replay --mode mock mcp.twc
```

Drop-in `mcpServers` config example:
```json
{
  "mcpServers": {
    "filesystem-mock": {
      "command": "tapwall",
      "args": ["replay", "--mode", "mock", "/path/to/mcp.twc"]
    }
  }
}
```

### 2. HTTP/JSONL Reverse Proxy + Offline Mock Replay
```bash
# Record real API calls with a $2.00 cap
tapwall record -o run1.twc --cap 2.00 --listen 127.0.0.1:8787 --upstream https://api.openai.com \
  -- env OPENAI_BASE_URL=http://127.0.0.1:8787/v1 python3 agent.py

# Offline mock replay (--mock-match exact|normalized|method-path)
tapwall replay --mode mock --mock-match exact --listen 127.0.0.1:8787 run1.twc \
  -- env OPENAI_BASE_URL=http://127.0.0.1:8787/v1 python3 agent.py
```

### 3. Pipe / Raw Binary Telemetry + LCS Step Diff
```bash
cat frames_v1.bin | tapwall record -o v1.twc
cat frames_v2.bin | tapwall record -o v2.twc
tapwall diff v1.twc v2.twc
```

### 4. Crash Recovery (`SIGKILL` / Torn Write)
```bash
tapwall repair crashed.twc
```

---

## Built-in Zero-Config Rules (`--fw off|warn|block`)

| Rule | Trigger | `warn` | `block` |
|---|---|---|---|
| `FW_BUDGET` | `--cap` USD spend limit or `--max-calls` reached | Alerts at 80% / 100% | HTTP `402` pre-flight / mid-stream SSE abort |
| `FW_LOOP` | `>=5` identical normalized calls in 10s or `>=3` error-retry cycles | Logs alert + `FW_ALERT` | HTTP `429` / terminates child |
| `FW_SECRET` | API keys (`sk-...`, `AKIA...`, `ghp_...`, JWTs, PEMs) + Shannon entropy (`H > 4.5`) | Flags + masks if `--redact` | HTTP `403` / aborts SSE or pipe before egress |
| `FW_DRIFT` | Payload `>10x` EMA (`>1MB`) or JSON key Jaccard similarity `<0.30` | Logs drift warning | HTTP `502` / halts stream |
| `FW_DANGER` | `rm -rf /`, `mkfs`, `dd of=/dev/`, `DROP TABLE`, `curl ... \| sh`, `~/.ssh/` writes | Logs danger alert | Drops payload & halts |

---

## Security Model & Limitations

- **Local dev/test guardrail:** `tapwall` uses deterministic heuristics, regex/entropy checks, and local token metering to catch accidental leaks, runaway loops, and runaway API bills. It is **not** an OS sandbox, chroot, or standalone perimeter security boundary.
- **Loopback proxy by default:** Keep `--listen` bound to loopback (`127.0.0.1:8787`). Do **not** expose the proxy directly to untrusted networks without external authentication and TLS termination.
- **HTTP body limit:** Proxy requests and responses are bounded at `16 MiB` (oversized payloads fail explicitly with `413` / `502` rather than truncating silently).
- **No TLS MITM:** HTTP capture operates as a local HTTP reverse proxy (`BASE_URL` / `TAPWALL_PROXY_URL`) rather than installing a root CA certificate.

---

## Build & Test
```bash
make vet
make test   # or: make race (on Linux/macOS)
make build  # static binary -> ./bin/tapwall
make cross  # linux/darwin amd64/arm64 -> ./dist/
```

## License

Licensed under the **PolyForm Noncommercial 1.0.0** — see [LICENSE](./LICENSE) for details.

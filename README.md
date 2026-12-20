# tapwall

Adaptive zero-config replay firewall in a single static binary (no Docker, no DB, no SDKs).

## Status: v0.1 (WIP — Day 1)
- [x] Binary single-file cassette format (`.twc`) with CRC32C, 8-byte alignment, O(1) seq seek & O(log N) timestamp seek
- [ ] Torn-write crash recovery scanner
- [ ] Adaptive input detector (`stdio`, `http`, `jsonl`, `raw binary`) & causality tracker
- [ ] Built-in zero-config firewall rules (`loop`, `secret`, `drift`, `danger`)
- [ ] `record` / `replay` (`strict` & `mock`) / `diff` / `inspect` CLI

## Build & Test
```bash
make race
make build
```

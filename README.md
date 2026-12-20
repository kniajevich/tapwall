# tapwall

> **Licensing Notice (Dual Licensing)**
> This project is source-available under the **PolyForm Noncommercial License 1.0.0**.
> Commercial use, SaaS hosting, or redistribution in commercial products requires a paid license.
> **Commercial licensing:** contact kniajevich.


Adaptive zero-config replay firewall in a single static binary (no Docker, no DB, no SDKs).

## Status: v0.1 (WIP — Day 2)
- [x] Binary single-file cassette format (`.twc`) with CRC32C, 8-byte alignment, O(1) seq seek & O(log N) timestamp seek
- [x] Torn-write crash recovery scanner (`OpenRecover` & `Repair`)
- [ ] Adaptive input detector (`stdio`, `http`, `jsonl`, `raw binary`) & causality tracker
- [ ] Built-in zero-config firewall rules (`loop`, `secret`, `drift`, `danger`)
- [ ] `record` / `replay` (`strict` & `mock`) / `diff` / `inspect` CLI

## Build & Test
```bash
make vet && make test && make build
```

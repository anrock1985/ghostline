# L2 Game Client Injection Methods — Research Summary

**Source:** eidolon project research docs (03-projects.md, 04-sources.md, 25-ig-bot-observations.md)  
**Date:** 2026-12-05  
**Purpose:** Extract practical injection/hooking approaches for ghostline (x86 DLL → l2.exe)

---

## 1. Integration Approaches (from 04-sources.md)

| Approach | Boundary | Key Requirement |
|----------|----------|-----------------|
| **Packet IG via external proxy** | Game stays open; separate process handles traffic | Client supports proxy connection |
| **Packet IG via client interface** | Adapter uses interface provided/supported by build | Confirmed integration point for this build |
| **OOG with own session** | Bot connects independently | Auth, server select, world enter verified |
| **Passive diagnostics** | Analyzer reads capture/log | Depends on profile & analyzer |

**ghostline relevance:** We use **"Packet IG via client interface"** — in-process DLL hooking Engine.dll + IAT ws2_32 hooks.

---

## 2. Open-Source IG Bots — Architecture Patterns (from 03-projects.md & 25-ig-bot-observations.md)

### High-Priority C++ In-Game Bots (Interlude)

| Project | Integration Method | IPC | Key Insight |
|---------|-------------------|-----|-------------|
| **ciws/L2Bot** | In-process DLL (x86) → Named Pipe → WPF panel | JSON over Named Pipe | 50ms publish cycle; hero state first; full session snapshot on reconnect |
| **k0t9i/L2Bot2.0** | In-process (C++/Delphi?) → Named Pipe → C# panel | JSON over Named Pipe | EntityHandler: create/update/delete by ID; late-joining observer can't reconstruct full world |
| **BudongJW/L2Grinder** | Memory read + Named Pipe → WPF | Same as L2Bot2.0 | EntityHandler.cs byte-for-byte identical to L2Bot2.0 |
| **xarkes/L2Bot** | In-process DLL → IPCSocket → BotWindow | Custom binary IPC | PacketParser.cpp: ParseLineage2Packet → GameLogic; distinguishes DIE vs DELETE_OBJECT |
| **Rafflesia (Ssttuudd)** | In-process DLL → external panel | Custom | Protocol140: MY_TARGET_SELECTED, TARGET_SELECTED, DELETE_OBJECT |

### Common Patterns Across Projects

1. **In-process DLL injection** — All Interlude C++ bots inject x86 DLL into l2.exe
2. **Named Pipe IPC** — JSON (ciws, L2Bot2.0, L2Grinder) or custom binary (xarkes)
3. **Engine.dll hooking** — Hook recv/send or internal packet handlers
4. **Entity/World model** — Maintain local entity index by ObjectID; publish deltas
5. **Reconnect handling** — Reset outgoing message builder; full state resync

---

## 3. Packet Hooking Locations (from 25-ig-bot-observations.md)

### ciws/L2Bot — WorldHandler.cpp
```cpp
// Publish cycle: 50ms pause
// Order: Hero state → others → snapshot
// Reconnect: outgoing message builder reset
```

### xarkes/L2Bot — PacketParser.cpp
```cpp
// Entry: ParseLineage2Packet(bytes) → GameLogic
// Tables: 28 and 140 (explicitly selects 140)
// Branches: DIE (KillEntity) vs DELETE_OBJECT (DeleteObject)
```

### L2Bot2.0 / L2Grinder — EntityHandler.cs
```csharp
// Update(op, content): find by ID → create/update/delete
// Late observer limitation: unknown ID updates skipped
// GetAliveMobsSortedByDistanceToHero(): filter → height check → sort
```

### Rafflesia — Packet140.cpp
```cpp
// MY_TARGET_SELECTED → setPlayerTarget(id, levelDiff)
// TARGET_SELECTED → setActorTarget(actorId, targetId, coords)
// DELETE_OBJECT → removeActor(id) → if was target, clear target first
```

---

## 4. Protocol Resources for Interlude (from 04-sources.md)

| Resource | Value |
|----------|-------|
| **unc1e article (PVSM/Habr)** | Primary source for Interlude client packet processing internals |
| **yv84/pyph — packetsInterlude.ini** | Packet structure definitions (completeness unverified for LS x10) |
| **eldarkg/lineage2wireshark** | Lua dissectors for login/game (manual protocol select) |
| **L2PHX (ixkor/l2ph)** | Delphi sources, 9 protocol tables; Freya/H5/GOD byte-identical |
| **L2Net/L2Net** | C# IG+OOG; ClientThread reads from game client socket |

---

## 5. Key Technical Lessons for ghostline

### A. Hooking Strategy (validated by multiple projects)
- **Engine.dll internal functions** (recv/send handlers) preferred over IAT
- **Backward scanner** needed to find true function entry (SEH prologue > stack alloc)
- **Signature caching** critical — rescanning every run is slow/unreliable

### B. IPC Design (proven pattern)
```
l2.exe (injected DLL) ←Named Pipe (JSON)→ ghostline-probe/launcher
```
- ciws: 50ms publish cycle, hero-first ordering
- L2Bot2.0: JSON ops {create, update, delete} by ObjectID
- **ghostline current**: `\\.\pipe\ghostline-<PID>`, JSON v1 — matches pattern

### C. Packet Capture Completeness
- **IN packets**: Hook Engine.dll recv handler (ReceivedRawPacket) ✅ Working
- **OUT packets**: Hook Engine.dll send handler (SendRawBunch) OR IAT ws2_32!send
- **Critical**: Must capture at **Engine.dll boundary** (plaintext) not ws2_32 (encrypted)

### D. State Management
- Maintain entity index by ObjectID (all projects do this)
- Handle late-join: full snapshot on connect (ciws does this)
- Distinguish DIE vs DELETE_OBJECT (xarkes, Rafflesia)
- Track target selection: MY_TARGET_SELECTED vs TARGET_SELECTED (Rafflesia)

### E. Version/Revision Handling
- Interlude has multiple revisions (protocol 140, 28, 306...)
- xarkes explicitly selects table 140 at init
- L2PHX: Freya/H5/GOD tables byte-identical
- **ghostline**: SignatureCache tied to Engine.dll SHA-256 + profile version

---

## 6. Recommended Next Steps for ghostline

### Immediate (Stage 1 — Passive Observation)
1. **Fix OUT capture** — IAT send detour stack offset bug (in progress v0.1.101)
2. **Validate Engine.dll send hook** — send_cand1/2/3 body probes vs IAT send
3. **Add packet direction metadata** — IN/OUT tag in JSON protocol

### Stage 2 — Active Injection
1. **Implement SendPacket hook** — Engine.dll SendPacket (encrypted) for injection
2. **Add command channel** — Named Pipe commands: MoveTo, Attack, UseSkill, Say
3. **Entity state model** — Local ObjectID index with create/update/delete

### Architecture Hardening
1. **SignatureCache persistence** — Already implemented, verify loading works
2. **Backward scanner robustness** — SEH > Standard > StackAlloc priority (done)
3. **Retry on UnexpectedPrologue** — Learn signature, retry at corrected entry (done)
4. **Callee-saved register preservation** — Fixed in v0.1.101 IAT send detour

---

## 7. Reference Links (from source docs)

### Top Protocol References
- [l2js-client (H5)](https://github.com/npetrovski/l2js-client) — Best H5 protocol impl
- [l2py-highfive-client PROTOCOL.md](https://github.com/gigabelka/l2py-highfive-client-l2jmobius/blob/main/docs/PROTOCOL.md) — H5 273 spec, claims 267/268/271 same wire format
- [L2ex (Interlude server)](https://github.com/ignaciochemes/L2ex) — Server-side packet handlers for Interlude
- [Lineage2Elbera (Interlude gateway)](https://github.com/elberacasa/Lineage2Elbera) — WS ↔ TCP gateway

### Top IG Bot Sources
- [ciws/L2Bot](https://github.com/ciws/L2Bot) — **Best Interlude in-game bot reference** (C++, WPF, Named Pipe)
- [k0t9i/L2Bot2.0](https://github.com/k0t9i/L2Bot2.0) — EntityHandler JSON IPC pattern
- [xarkes/L2Bot](https://github.com/xarkes/L2Bot) — PacketParser → GameLogic flow
- [Ssttuudd/Rafflesia](https://github.com/Ssttuudd/Rafflesia) — Target selection packet handling

### Diagnostic Resources
- [unc1e on PVSM](https://www.pvsm.ru/zashhita-ot-botov/263063) — Interlude client internals
- [L2PHX snapshot](https://github.com/ixkor/l2ph/tree/9d6ceae4b8c649a5a18339cc6fddc726d5633d0a) — Delphi packet tables
- [yv84/pyph packetsInterlude.ini](https://github.com/yv84/pyph/blob/HEAD/src/l2/packets/packetsInterlude.ini)

---

## 8. Ghostline-Specific Action Items

| Item | Status | Source Validation |
|------|--------|-------------------|
| IAT send detour fixed (callee-saved, esp_ptr) | ✅ v0.1.101 | ciws/L2Net use in-process hooks |
| Engine.dll send_cand1/2/3 body probes | 🔄 Testing | xarkes/Rafflesia hook internal handlers |
| SignatureCache load on install() | ✅ Fixed | All projects cache signatures |
| Backward scanner SEH priority | ✅ Implemented | Validated by multiple projects |
| Named Pipe JSON v1 protocol | ✅ Matches pattern | ciws/L2Bot2.0 use JSON over Named Pipe |
| OUT packet capture at Engine.dll boundary | ❌ Blocked | Critical — plaintext only at Engine.dll |

---

**Bottom line:** The open-source Interlude IG bots (ciws, L2Bot2.0, xarkes, Rafflesia) all use **in-process x86 DLL injection + Named Pipe IPC + Engine.dll packet hooks**. Our ghostline architecture aligns with this proven pattern. The main blocker is OUT packet capture — must hook Engine.dll send path (SendRawBunch) not ws2_32!send (encrypted).
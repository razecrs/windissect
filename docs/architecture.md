# Architecture

Windissect keeps three things apart: what it observed in the binary, what it
claims from those observations, and what it is willing to emit as callable
code. An observation only becomes a usable declaration once its proof passes.

```mermaid
flowchart LR
    A[DLL / EXE / SYS] --> B[PE parser]
    P[Matching PDB] --> C[PDB symbols and types]
    B --> D[IR]
    C --> D
    O[Optional IDA / r2 observations] --> E[Evidence importer]
    E --> D
    D --> F[Disassembly]
    D --> G[RTTI, layout, reflection]
    F --> H[Evidence, claims, proofs, conflicts]
    G --> H
    H --> V{Verification}
    V -->|verified| I[Verified C / C++ / Rust]
    V -->|candidate| J[Candidate output]
    H --> S[Semantic projection + compiler check]
    S --> V
    D --> K[Build archive]
    K --> L[Build diff]
```

## Pipeline

1. **PE identity.** Machine type, image base, timestamp, sections, exports,
   ordinals, forwarders, imports, relocations, CodeView GUID and age, SHA-256.
2. **PDB extraction.** The PDB is checked against the PE, then public symbols,
   module procedures, thunks, data and type records are collected.
3. **Demangling.** MSVC names become structured signatures. The raw text is
   kept when parsing fails.
4. **Enrichment.** Architecture-aware disassembly gives function ranges, body
   hashes, direct calls, imports and jump thunks.
5. **RTTI, layout and reflection.** Vftables, member-access observations,
   allocation sizes and property metadata.
6. **Evidence graph.** Evidence, claims, proofs and conflicts are stored in
   the IR alongside the data.
7. **Semantic projection.** Class and union layouts, inheritance, vtable order
   and enums are projected into separate verified and candidate models, then
   compiled as C++ and Rust to check them.
8. **Emission.** C/C++, Rust, symbol tables, assembly, documentation and
   evidence reports are generated from the IR only.
9. **History.** Immutable per-build snapshots and diffs between adjacent
   builds.

## Trust rules

- A PDB whose GUID and age don't match the PE is rejected.
- Code for an unsupported architecture is never decoded as another one.
  Metadata is still extracted, disassembly-based analysis is withheld.
- Forwarded exports and data are never disassembled as functions.
- Unknown types stay explicitly unknown.
- A claim is verified only when evidence exists, every proof obligation passes
  and no open conflict names it.
- Callable C++ and Rust helpers also need verified address and signature
  claims for the same symbol.
- A vftable slot is named only when the choice is forced: one virtual alias of
  the table's own class, else one in its known hierarchy. When several
  hierarchy aliases share the address (ICF), the slot stays unnamed. With no
  hierarchy alias, the slot takes the target's name only if the PDB holds
  exactly one code symbol there and it parses as a virtual member: the table's
  public `??_7` symbol gives its class external linkage, so any other function
  folded onto that address would be a second name. Each named slot records
  the rule that named it (`target_identity`).
- A base named only by a `ClassInfo<Derived, Base, ...>` template stays a
  candidate. When Derived's primary vftable matches all of Base's slots, the
  match is recorded as evidence (`msvc.vftable-prefix-base`) with a failing
  proof: it can't show that the template's argument is the direct base, that
  the PDB names every function a slot holds, or that the base sits at offset
  0. Proving the base takes RTTI or PDB layout evidence.
- Reference headers from other projects can open a recovery job but can never
  verify one. Only evidence from the exact PE, PDB or disassembly can.
- Discovered functions are never called automatically. Runtime probing needs
  an explicit `--probe-manifest`, runs each call in its own helper process,
  and is DLL-only.
- Generated addresses are RVAs relative to the image base recorded in the IR.

## Modules

| Module | Responsibility |
|---|---|
| `main.rs`, `cli_schema.rs`, `settings.rs` | CLI entry point, JSON command schema reflection for front-ends, shared settings |
| `selfupdate.rs`, `file_access.rs` | GitHub release checks/updates/rollback, Restart Manager file-lock diagnostics |
| `extract.rs`, `pdbsym.rs`, `pdbtype.rs`, `strings.rs` | PE identity and exports, PDB symbols/procedures/types, ASCII/UTF-16LE string scan |
| `demangle.rs`, `typeparse.rs` | MSVC demangling (with `dbghelp` fallback) and type parsing |
| `enrich.rs`, `descent.rs`, `stream.rs` | Function boundaries, recursive descent, instructions, body/shape hashes, calls, imports, RAM/disk/hybrid spilling |
| `rtti.rs`, `layoutinfer.rs`, `reflection.rs`, `prefix_base.rs` | PE-native RTTI & vftables, x64 `this`-alias layout dataflow, reflection metadata, vftable-prefix base evidence |
| `prove_member_call.rs`, `syscalls.rs` | Standalone member-call dataflow prover, `ntoskrnl`/`win32k` syscall tables and 9-obligation stub proofs |
| `decompile.rs` | Optional headless IDA Pro / Hex-Rays candidate pseudocode adapter |
| `winmd.rs`, `emit_winrt.rs` | ECMA-335 `.winmd` metadata extraction and `WinRT` C IID/vtable/struct headers |
| `asar.rs`, `electron_js.rs`, `electron.rs` | Electron `.asar` parsing, loader exact shape, API & IPC channel recovery |
| `model.rs`, `hex.rs` | IR: evidence, claims, proofs, conflicts, symbols, types, semantic facts |
| `verify.rs`, `scorecard.rs` | Graph and identity invariants, corpus-wide coverage scorecard |
| `emit.rs`, `emit_rust.rs`, `emit_syms.rs` | C/C++ headers, call helpers, Rust FFI crates, C symbol tables |
| `emit_evidence.rs`, `emit_asm.rs`, `docs.rs` | Evidence output, annotated assembly, Markdown docs |
| `diff.rs`, `history.rs`, `archive.rs`, `rewindows.rs` | Build diffs, per-build archives, offline corpus helpers (`deps`, `symbols`, `manifest`, `catalog`), ReWindows split/join |
| `evidencepack.rs`, `oracle.rs` | Evidence pack validation, IDA/r2 imports checked against binary identity |
| `refine.rs`, `recovery_plan.rs` | Reference gap analysis, recovery jobs, recovery plan |
| `semantic.rs`, `semantic_emit.rs` | Semantic projection and verified/candidate C++ and Rust |
| `semantic_validate.rs`, `semantic_score.rs` | Compiler round-trips and precision scoring against an oracle |
| `semantic_probe.rs` | Isolated, manifest-driven runtime probing |
| `pgressive.rs` | Exhaustive PE/PDB inventory |
| `cmd/windissect` | Fleet discovery, symbol server downloads, local PDB validation, caching, batch runs |
| `gui/`, `tui/` | Desktop workbench (`gpui-kit`) and interactive terminal UI (Ink) |

## Commands

| Command | What it does |
|---|---|
| `analyze`, `extract` | Full workspace analysis or build IR from a PE and optional PDB (`--stream ram\|disk\|hybrid`) |
| `decompile`, `strings` | Optional IDA candidate pseudocode, printable ASCII/UTF-16LE string search |
| `winmd`, `emit-winrt` | Extract `.winmd` `WinRT` metadata and emit C IID/vtable/struct headers |
| `electron` | Inspect Electron apps (`.asar`, loader `index.js`, version, APIs, IPC channels) |
| `pgressive` | Inventory every PE/PDB category, including ones not yet modeled |
| `verify`, `scorecard` | Check IR invariants and measure verified coverage across a corpus |
| `classes`, `prove-member-call`, `syscalls` | List classes, prove member calls from instruction IR, recover/prove syscall tables |
| `emit-headers`, `emit-cpp` | C/C++ headers for all classes or one class |
| `emit-rust`, `emit-syms` | Rust FFI crate, C symbol table |
| `emit-evidence`, `emit-asm`, `doc` | Evidence output, annotated assembly, Markdown docs |
| `diff`, `record-build`, `rewindows` | Compare two IRs, archive a build, split/join IRs for ReWindows git repos |
| `deps`, `symbols`, `manifest`, `catalog` | Offline dependency graph, symbol-server URLs, target manifests, history catalog |
| `refine`, `score-semantic` | Reference comparison, semantic recovery, precision scoring against an oracle |
| `validate-evidence-pack`, `import-oracle` | Evidence packs and IDA/r2 imports |
| `settings`, `commands`, `update`, `rollback` | Shared settings, JSON CLI schema, in-place self-update and rollback |

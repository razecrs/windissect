//! Categorized documentation generator for Windissect IR databases.

use crate::model::Database;
use anyhow::Result;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

/// Generate codebase documentation and API reference pages.
pub fn generate_all(db: Option<&Database>, out_dir: &Path) -> Result<()> {
    fs::create_dir_all(out_dir)?;
    generate_codebase_md(&out_dir.join("codebase.md"))?;
    if let Some(db) = db {
        let api_dir = out_dir.join("api");
        fs::create_dir_all(&api_dir)?;
        generate_api_md(db, &api_dir)?;
    }
    Ok(())
}

fn generate_codebase_md(path: &Path) -> Result<()> {
    let content = r"# Codebase Architecture

Overview of the Windissect PE/PDB/WinRT/Electron dissection pipeline and its module structure.

## Pipeline Overview

1. **CLI & configuration** (`main.rs`, `cli_schema.rs`, `settings.rs`, `selfupdate.rs`, `file_access.rs`): parses commands with `clap`, exposes a machine-readable command schema for the GUI/TUI, loads shared settings, checks GitHub Releases for updates, and diagnoses locked files on Windows.
2. **PE, PDB & WinRT extraction** (`extract.rs`, `pdbsym.rs`, `pdbtype.rs`, `demangle.rs`, `typeparse.rs`, `descent.rs`, `winmd.rs`, `strings.rs`, `model.rs`): parses PE binaries and matching PDBs, demangles MSVC declarations into structured signatures, discovers functions without unwind metadata, reads `.winmd` metadata, discovers strings, and populates the target-independent IR (`Database`).
3. **Disassembly, streaming & proof recovery** (`enrich.rs`, `stream.rs`, `rtti.rs`, `layoutinfer.rs`, `reflection.rs`, `prefix_base.rs`, `prove_member_call.rs`, `syscalls.rs`, `refine.rs`, `pgressive.rs`): decodes x86/x64 instruction streams and CFGs (optionally spilled to disk via `ram`, `disk`, or `hybrid` streaming), recovers MSVC vftables, member offsets, bitfields, allocation sizes, syscall tables, template base prefixes, and proof-gated claims.
4. **Semantic projection & validation** (`semantic.rs`, `semantic_emit.rs`, `semantic_probe.rs`, `semantic_score.rs`, `semantic_validate.rs`, `recovery_plan.rs`, `oracle.rs`, `evidencepack.rs`): projects verified/candidate classes and enums, supports opt-in runtime probing and manual oracle imports, compiles emitted semantic headers to round-trip validate them, scores precision, and tracks remaining recovery gaps.
5. **Emitters & projections** (`emit.rs`, `emit_asm.rs`, `emit_evidence.rs`, `emit_rust.rs`, `emit_syms.rs`, `emit_winrt.rs`, `decompile.rs`, `docs.rs`, `rewindows.rs`): generates C++ headers, Rust FFI crates, plain C23 symbol tables, WinRT IID/vtable headers, annotated disassembly, separated verified/candidate evidence, optional external decompiler output, documentation, and deterministic split ReWindows text trees.
6. **Corpus, history, diffing & quality gates** (`archive.rs`, `diff.rs`, `history.rs`, `scorecard.rs`, `verify.rs`, `hex.rs`): builds dependency graphs, PDB symbol-server queries, manifests, build-history catalogs, IR diffs, coverage scorecards (verifying `analysis-manifest.json` binary hashes), and structural IR verification.
7. **Electron inspection** (`electron.rs`, `electron_js.rs`, `asar.rs`): inspects Electron host binaries, `.asar` archives (with integrity verification and safe unpacking), loader `index.js`, APIs, and IPC channels.

## Modules

| Module | Group | Description |
|---|---|---|
| [`main.rs`](../src/main.rs) | CLI | CLI entrypoint, command dispatch, `extract_streamed`, `analyze`, and IR serialization. |
| [`cli_schema.rs`](../src/cli_schema.rs) | CLI | `windissect commands --json`: clap-derived CLI schema for GUI/TUI integration. |
| [`settings.rs`](../src/settings.rs) | CLI | Shared settings file used by CLI, TUI, GUI, and fleet driver. |
| [`selfupdate.rs`](../src/selfupdate.rs) | CLI | Release update checks, SHA-256 verification, in-place `update`, and `rollback`. |
| [`file_access.rs`](../src/file_access.rs) | CLI | File-access preflight with Windows locking-process diagnostics. |
| [`extract.rs`](../src/extract.rs) | Extraction | PE export/unwind/GuardCF/SafeSEH reader (`goblin`) and PDB GUID extractor. |
| [`pdbsym.rs`](../src/pdbsym.rs) | Extraction | PDB symbol iterator (`pdb` crate) for public/private internal functions and streams. |
| [`pdbtype.rs`](../src/pdbtype.rs) | Extraction | PDB TPI extraction for classes, fields, bases, enums, and virtual slots. |
| [`demangle.rs`](../src/demangle.rs) | Extraction | MSVC demangler (`msvc-demangler`), declaration parser, and function classifier. |
| [`typeparse.rs`](../src/typeparse.rs) | Extraction | C++ type parser (builtins, pointers, templates, function pointers). |
| [`descent.rs`](../src/descent.rs) | Extraction | Recursive-descent function discovery for images without unwind metadata. |
| [`winmd.rs`](../src/winmd.rs) | Extraction | Windows metadata (`.winmd`) extraction. |
| [`strings.rs`](../src/strings.rs) | Extraction | Fast ASCII and UTF-16LE string discovery with PE RVA mapping. |
| [`model.rs`](../src/model.rs) | IR | Target-independent IR data models (`Database`, `Symbol`, `FunctionAnalysis`, proof graph, semantic model). |
| [`enrich.rs`](../src/enrich.rs) | Recovery | Parallel disassembly (`iced-x86`), reloc-normalized body/shape hashing, CFG, call graph, and imports. |
| [`stream.rs`](../src/stream.rs) | Recovery | `ram` / `disk` / `hybrid` instruction stream storage and pre-rendered JSON spilling. |
| [`rtti.rs`](../src/rtti.rs) | Recovery | PE-native MSVC vftable recovery for stripped public PDBs. |
| [`layoutinfer.rs`](../src/layoutinfer.rs) | Recovery | Conservative x64 `this`-dataflow observations, bitfields, and allocation-size proofs. |
| [`reflection.rs`](../src/reflection.rs) | Recovery | Reflection system metadata recovery. |
| [`prefix_base.rs`](../src/prefix_base.rs) | Recovery | Vftable-prefix evidence for template-named base classes. |
| [`prove_member_call.rs`](../src/prove_member_call.rs) | Recovery | Forward dataflow proving `this`-member offset and indirect vtable slot calls. |
| [`syscalls.rs`](../src/syscalls.rs) | Recovery | System service table extraction and stub-based proof verification. |
| [`refine.rs`](../src/refine.rs) | Recovery | Evidence-gated refinement rules, PDB callable proofs, and reference candidate imports. |
| [`pgressive.rs`](../src/pgressive.rs) | Recovery | Exhaustive, evidence-preserving PE/PDB inventory mode (honors `--stream`). |
| [`semantic.rs`](../src/semantic.rs) | Semantic | Proof-gated semantic projection and constraint aggregation. |
| [`semantic_emit.rs`](../src/semantic_emit.rs) | Semantic | Separate verified and candidate semantic output emitters. |
| [`semantic_probe.rs`](../src/semantic_probe.rs) | Semantic | Exact-build, opt-in semantic runtime probe runner and importer. |
| [`semantic_score.rs`](../src/semantic_score.rs) | Semantic | Deterministic scoring of proof-gated semantic facts against an oracle. |
| [`semantic_validate.rs`](../src/semantic_validate.rs) | Semantic | Compiler round-trip validation for emitted semantic headers. |
| [`recovery_plan.rs`](../src/recovery_plan.rs) | Semantic | Inventory of semantic and ABI gaps left by refinement. |
| [`oracle.rs`](../src/oracle.rs) | Semantic | Normalized imports of optional observations from manual tools (IDA, radare2). |
| [`evidencepack.rs`](../src/evidencepack.rs) | Semantic | Versioned manual evidence corpora that gate automated recovery rules. |
| [`emit.rs`](../src/emit.rs) | Emitters | C++ class header generator. |
| [`emit_asm.rs`](../src/emit_asm.rs) | Emitters | Annotated native-syntax disassembly fallback emitter. |
| [`emit_evidence.rs`](../src/emit_evidence.rs) | Emitters | Separated verified-claims and evidence-only candidate output emitter. |
| [`emit_rust.rs`](../src/emit_rust.rs) | Emitters | Modular Rust FFI bindings crate generator. |
| [`emit_syms.rs`](../src/emit_syms.rs) | Emitters | Plain C23 symbol table emitter (mangled name to RVA). |
| [`emit_winrt.rs`](../src/emit_winrt.rs) | Emitters | C header emitter for WinRT interface IIDs and ABI vtable slots. |
| [`decompile.rs`](../src/decompile.rs) | Emitters | Optional external decompiler adapter (candidate pseudocode only). |
| [`docs.rs`](../src/docs.rs) | Emitters | Categorized codebase architecture and API reference generator. |
| [`rewindows.rs`](../src/rewindows.rs) | Emitters | Deterministic split/join text representation of an IR for version control. |
| [`archive.rs`](../src/archive.rs) | Corpus | Dependency graphs, symbol-server URL queries, manifests, and history catalogs. |
| [`diff.rs`](../src/diff.rs) | Corpus | Stable structural diff between two IR databases and atomic file writing. |
| [`history.rs`](../src/history.rs) | Corpus | Per-target, per-build IR archive and adjacent-build change reports. |
| [`scorecard.rs`](../src/scorecard.rs) | Quality | Coverage scorecard across modules with `analysis-manifest.json` SHA-256 gating. |
| [`verify.rs`](../src/verify.rs) | Quality | IR structural invariants and ground-truth spot checks. |
| [`hex.rs`](../src/hex.rs) | Utility | Upper/lower hexadecimal byte encoding helpers. |
| [`electron.rs`](../src/electron.rs) | Electron | Electron app inspection orchestrator (binaries, `.asar`, loader, IPC). |
| [`electron_js.rs`](../src/electron_js.rs) | Electron | Zero-copy JavaScript lexer and Electron loader/API/IPC analyzer. |
| [`asar.rs`](../src/asar.rs) | Electron | Electron `.asar` archive parser, integrity verifier, and safe unpacker. |
";
    fs::write(path, content)?;
    Ok(())
}

fn classify_category(class: &str) -> &'static str {
    match crate::emit::category_dir(class) {
        "layouts" => "Layout Managers",
        "accessibility" => "Accessibility & UIA Providers",
        "parsing" => "XML & Parsing Engine",
        "animation" => "Animation & PVL",
        "controls" => "Controls & Widgets",
        "behaviors" => "Behaviors & Policies",
        "values" => "Values & Data Types",
        "core" => "Core & Base Elements",
        "containers" => "Containers & Composites",
        _ => "Utilities & Helpers",
    }
}

fn generate_api_md(db: &Database, api_dir: &Path) -> Result<()> {
    let classes = crate::emit::classes(db);
    let mut categorized: BTreeMap<&'static str, Vec<(&String, &String, usize)>> = BTreeMap::new();

    for item @ (_, class, _) in &classes {
        let cat = classify_category(class);
        categorized
            .entry(cat)
            .or_default()
            .push((&item.0, &item.1, item.2));
    }

    let mut index = String::new();
    let _ = write!(index, "# {} API Reference\n\n", db.binary.file);
    let _ = write!(
        index,
        "Total symbols: **{}** | Total classes: **{}**\n\n",
        db.symbols.len(),
        classes.len()
    );

    // Category Table of Contents
    index.push_str("## Category Index\n\n");
    for cat in categorized.keys() {
        let anchor = cat
            .to_lowercase()
            .chars()
            .map(|c| {
                if c.is_alphanumeric() || c == ' ' || c == '-' {
                    c
                } else {
                    ' '
                }
            })
            .collect::<String>()
            .split_whitespace()
            .collect::<Vec<_>>()
            .join("-");
        let _ = writeln!(index, "- [{cat}](#{anchor})");
    }
    index.push_str("\n---\n\n");

    // Check for duplicate class names across namespaces
    let mut name_counts: BTreeMap<String, usize> = BTreeMap::new();
    for (_, class, _) in &classes {
        let clean = crate::emit::sanitize_filename(class);
        *name_counts.entry(clean).or_default() += 1;
    }

    // Render each category
    for (cat, class_list) in &categorized {
        let _ = write!(index, "## {cat}\n\n");
        index.push_str("| Namespace | Class | Members | Link |\n|---|---|---|---|\n");

        for (ns, class, count) in class_list {
            let clean = crate::emit::sanitize_filename(class);
            let file_name = if name_counts.get(&clean).copied().unwrap_or(0) <= 1 {
                format!("{clean}.md")
            } else {
                format!(
                    "{}_{clean}.md",
                    if ns.is_empty() {
                        "global".into()
                    } else {
                        crate::emit::sanitize_filename(ns)
                    }
                )
            };
            let _ = writeln!(
                index,
                "| `{ns}` | `{class}` | {count} | [{class}](./{file_name}) |"
            );

            let class_page = render_class_page(db, ns, class, *count, cat);
            fs::write(api_dir.join(&file_name), class_page)?;
        }
        index.push('\n');
    }

    fs::write(api_dir.join("README.md"), index)?;
    Ok(())
}

fn render_class_page(db: &Database, ns: &str, class: &str, count: usize, category: &str) -> String {
    let mut page = String::new();
    let display_namespace = if ns.is_empty() { "global" } else { ns };
    let _ = write!(page, "# `{display_namespace}` :: `{class}`\n\n");
    let _ = write!(page, "**Category:** [{category}](./README.md)\n\n");
    let _ = write!(
        page,
        "Reconstructed from `{}`. Total members: **{count}**.\n\n",
        db.binary.file
    );
    page.push_str("```cpp\n");
    page.push_str(&crate::emit::cpp_class(db, ns, class));
    page.push_str("\n```\n\n## Member List\n\n");
    page.push_str("| Method | Return | Shape | Provenance | Exported |\n|---|---|---|---|---|\n");
    for symbol in db.symbols.iter().filter(|symbol| {
        !symbol.library
            && symbol.sig.parse_ok
            && symbol.sig.namespace.as_deref().unwrap_or("") == ns
            && symbol.sig.class.as_deref() == Some(class)
    }) {
        let method = symbol.sig.method.as_deref().unwrap_or("?");
        let ret = symbol
            .sig
            .ret
            .as_ref()
            .map_or("void", |ty| ty.text.as_str());
        let kind = format!("{:?}", symbol.kind);
        let provenance = format!("{:?}", symbol.provenance);
        let exported = if symbol.exported { "Yes" } else { "No (PDB)" };
        let _ = writeln!(
            page,
            "| `{method}` | `{ret}` | `{kind}` | `{provenance}` | {exported} |"
        );
    }
    page
}

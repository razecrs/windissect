//! System service tables: which number each system call has in this exact build.
//!
//! ntoskrnl.exe dispatches system call N through `KiServiceTable[N]` for the first
//! `KiServiceLimit` numbers; win32k.sys serves numbers 0x1000 and up through
//! `W32pServiceTable` and `W32pServiceLimit`. The PDB names the tables (data publics); the
//! entries themselves are read from the image bytes. The entry encoding is not assumed: every
//! layout the tables have used is tried (on disk both hold plain RVAs; the kernel compacts
//! them at boot), and one is accepted only when 99% of its entries land exactly on a function
//! start the same PDB names. Anything weaker emits no table.
//!
//! A target can carry several names: the linker folds identical bodies, so retired services
//! (`NtCreateEventPair`, `NtVdmControl`, ...) share one "not implemented" stub with a dozen other
//! names. Such an entry gets candidates, never a guessed name.
//!
//! Each entry becomes a claim in the proof graph, with evidence for the table entry, the PDB
//! function start and the user-mode stub, and a proof of nine obligations. The claim is
//! verified only when all nine hold; the stub ones (6-9) need `windissect syscalls --stubs
//! ntdll.dll` (or win32u.dll), so a table extracted alone stays unproven:
//! 1. pdb-identity: the PDB's GUID and age are the image's `CodeView` record.
//! 2. table-layout-proven: the layout resolves 99% of all entries to PDB function starts.
//! 3. number-in-limit: the number is below the image's own service limit.
//! 4. target-executable: the target lies in an executable section.
//! 5. target-named-function-start: a PDB function of this name starts exactly there.
//! 6. stub-loads-number: the stub export of this name begins `mov r10, rcx; mov eax, N`.
//! 7. stub-reaches-syscall: that stub reaches a `syscall` instruction.
//! 8. stub-unique: exactly one export loads N.
//! 9. same-build: kernel and stub image carry the same major.minor.build file version.

use crate::model::{
    Claim, ClaimStatus, ClaimSubject, Conflict, Database, Evidence, EvidenceKind, EvidenceLocation,
    EvidenceObservation, EvidenceTool, Proof, ProofObligation, Symbol, Usability,
};
use anyhow::{Context, Result, bail};
use goblin::pe::PE;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::path::Path;

/// At most this many services in one table: real tables have a few hundred to ~1,500.
const MAX_SERVICES: u32 = 8192;
/// Share of entries that must resolve to an exactly-named function start, in thousandths.
const MIN_RESOLVED_PER_MILLE: usize = 990;
/// win32k's numbers start here; ntoskrnl's are below.
const WIN32K_BASE: u32 = 0x1000;
/// How far past `mov eax, N` a stub may reach its `syscall` (ntdll's x64 stubs: 10 bytes,
/// past a `test byte ptr [7FFE0308h], 1; jne`).
const STUB_SYSCALL_WINDOW: usize = 32;
/// Rule and record id prefix for everything this pass puts in the proof graph.
const RULE: &str = "syscall-number";
const ID_PREFIX: &str = "syscall:";
const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;

/// What `windissect syscalls --stubs` found for one entry in one stub image.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StubCheck {
    pub image: String,
    /// The export that loads this number.
    pub export: String,
    pub reaches_syscall: bool,
    /// No other export of the image loads the same number.
    pub unique: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Syscall {
    /// The number user mode passes in `eax` (0x1000 and up for win32k).
    pub number: u32,
    /// The one service name the PDB gives the target, or the stub's name among a folded
    /// target's candidates once the stub has settled it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The service names a folded target carries, when there is more than one.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub candidates: Vec<String>,
    pub target_rva: u32,
    pub target_executable: bool,
    /// Arguments passed on the stack beyond the four in registers (compact encoding only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stack_args: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stub: Option<StubCheck>,
    /// "verified" (all nine obligations), "conflict" (the stub names another service),
    /// "kernel-only" (a stub image was read and none loads this number), or "unproven".
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StubImage {
    pub image: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    pub same_build: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyscallTable {
    /// "nt" (ntoskrnl) or "win32k".
    pub table: String,
    /// The PDB symbols the table and its count were read from, and where.
    pub table_symbol: String,
    pub table_rva: u32,
    pub limit_symbol: String,
    pub count: u32,
    /// The number of entry 0.
    pub number_base: u32,
    /// How entries were decoded: "rva32", "relative-shift4" (target = table + (entry >> 4),
    /// low nibble = stack arguments) or "va64".
    pub layout: String,
    /// Entries that landed exactly on a PDB-named function start.
    pub resolved: u32,
    /// The image's `CodeView` PDB identity (GUID+age), which extract matched to the PDB.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pdb_identity: Option<String>,
    /// The image's file version (major.minor.build.revision).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_version: Option<String>,
    /// The user-mode images compared with this table.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stub_images: Vec<StubImage>,
    pub entries: Vec<Syscall>,
}

struct TableSpec {
    table: &'static str,
    table_symbol: &'static str,
    limit_symbol: &'static str,
    number_base: u32,
    /// Prefixes that mark a service routine among a folded target's names.
    service_prefixes: &'static [&'static str],
}

const TABLES: [TableSpec; 2] = [
    TableSpec {
        table: "nt",
        table_symbol: "KiServiceTable",
        limit_symbol: "KiServiceLimit",
        number_base: 0,
        service_prefixes: &["Nt"],
    },
    TableSpec {
        table: "win32k",
        table_symbol: "W32pServiceTable",
        limit_symbol: "W32pServiceLimit",
        number_base: WIN32K_BASE,
        service_prefixes: &[
            "NtUser", "NtGdi", "NtDx", "NtDCompo", "NtBind", "NtMIT", "Nt",
        ],
    },
];

fn rva_to_offset(pe: &PE<'_>, rva: u32) -> Option<usize> {
    pe.sections.iter().find_map(|section| {
        let delta = rva.checked_sub(section.virtual_address)?;
        if delta >= section.size_of_raw_data {
            return None;
        }
        section
            .pointer_to_raw_data
            .checked_add(delta)
            .and_then(|value| usize::try_from(value).ok())
    })
}

fn rva_executable(pe: &PE<'_>, rva: u32) -> bool {
    pe.sections.iter().any(|section| {
        let size = section.virtual_size.max(section.size_of_raw_data);
        rva >= section.virtual_address
            && rva - section.virtual_address < size
            && section.characteristics & IMAGE_SCN_MEM_EXECUTE != 0
    })
}

fn read_u32(bytes: &[u8], pe: &PE<'_>, rva: u32) -> Option<u32> {
    let offset = rva_to_offset(pe, rva)?;
    Some(u32::from_le_bytes(
        bytes.get(offset..offset + 4)?.try_into().ok()?,
    ))
}

fn read_u64(bytes: &[u8], pe: &PE<'_>, rva: u32) -> Option<u64> {
    let offset = rva_to_offset(pe, rva)?;
    Some(u64::from_le_bytes(
        bytes.get(offset..offset + 8)?.try_into().ok()?,
    ))
}

/// The file version in the image's `VS_FIXEDFILEINFO` (signature 0xFEEF04BD), as
/// major.minor.build.revision.
fn file_version(bytes: &[u8]) -> Option<String> {
    let at = bytes
        .windows(4)
        .position(|w| w == [0xBD, 0x04, 0xEF, 0xFE])?;
    let word = |o: usize| -> Option<u32> {
        Some(u32::from_le_bytes(
            bytes.get(at + o..at + o + 4)?.try_into().ok()?,
        ))
    };
    let (ms, ls) = (word(8)?, word(12)?);
    Some(format!(
        "{}.{}.{}.{}",
        ms >> 16,
        ms & 0xFFFF,
        ls >> 16,
        ls & 0xFFFF
    ))
}

/// major.minor.build of a version: the same build of Windows, whatever its revision.
fn build_of(version: &str) -> String {
    version.split('.').take(3).collect::<Vec<_>>().join(".")
}

/// Entry `index` decoded under `layout`: (target RVA, stack arguments).
fn decode(
    layout: &str,
    bytes: &[u8],
    pe: &PE<'_>,
    table_rva: u32,
    index: u32,
) -> Option<(u32, Option<u8>)> {
    match layout {
        "relative-shift4" => {
            let raw =
                read_u32(bytes, pe, table_rva.checked_add(index.checked_mul(4)?)?)?.cast_signed();
            let target = i64::from(table_rva) + i64::from(raw >> 4);
            Some((
                u32::try_from(target).ok()?,
                Some(u8::try_from(raw & 0xF).ok()?),
            ))
        }
        "rva32" => Some((
            read_u32(bytes, pe, table_rva.checked_add(index.checked_mul(4)?)?)?,
            None,
        )),
        "va64" => {
            let va = read_u64(bytes, pe, table_rva.checked_add(index.checked_mul(8)?)?)?;
            let rva = va.checked_sub(pe.image_base)?;
            Some((u32::try_from(rva).ok()?, None))
        }
        _ => None,
    }
}

/// The name an entry gets from the names at its target: the one service-looking name, else
/// the one name; with several, none, and the service-looking ones (or all) as candidates.
fn name_entry(names: &[&str], prefixes: &[&str]) -> (Option<String>, Vec<String>) {
    let mut services: Vec<String> = names
        .iter()
        .filter(|n| prefixes.iter().any(|p| n.starts_with(p)))
        .map(|n| (*n).to_string())
        .collect();
    services.sort();
    services.dedup();
    match services.len() {
        1 => (services.pop(), Vec::new()),
        0 if names.len() == 1 => (Some(names[0].to_string()), Vec::new()),
        0 => {
            let mut all: Vec<String> = names.iter().map(|n| (*n).to_string()).collect();
            all.sort();
            all.dedup();
            (None, all)
        }
        _ => (None, services),
    }
}

fn codeview_identity(pe: &PE<'_>) -> Option<String> {
    let cv = pe.debug_data.as_ref()?.codeview_pdb70_debug_info.as_ref()?;
    let s = &cv.signature;
    // GUID fields are little-endian in the record; printed as symbol servers do.
    Some(format!(
        "{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}{}+{:X}",
        s[3],
        s[2],
        s[1],
        s[0],
        s[5],
        s[4],
        s[7],
        s[6],
        s[8..].iter().fold(String::with_capacity(16), |mut acc, b| {
            use std::fmt::Write as _;
            let _ = write!(acc, "{b:02X}");
            acc
        }),
        cv.age
    ))
}

/// The service tables of this image, each only when its entries prove their layout.
/// `pdb_symbols` are the PDB's publics and procedures for this exact image (extract has
/// already matched the PDB's identity to the image).
pub fn recover(bytes: &[u8], pe: &PE<'_>, pdb_symbols: &[Symbol]) -> Vec<SyscallTable> {
    let mut data: HashMap<&str, u32> = HashMap::new();
    let mut functions: HashMap<u32, Vec<&str>> = HashMap::new();
    for s in pdb_symbols {
        if s.is_code {
            functions.entry(s.rva).or_default().push(s.mangled.as_str());
        } else {
            data.entry(s.mangled.as_str()).or_insert(s.rva);
        }
    }
    let mut out = Vec::new();
    for spec in &TABLES {
        let (Some(&table_rva), Some(&limit_rva)) =
            (data.get(spec.table_symbol), data.get(spec.limit_symbol))
        else {
            continue;
        };
        let Some(count) = read_u32(bytes, pe, limit_rva) else {
            continue;
        };
        if count == 0 || count > MAX_SERVICES {
            continue;
        }
        let layouts: &[&str] = if pe.header.coff_header.machine == 0x8664 {
            &["rva32", "relative-shift4", "va64"]
        } else {
            &["rva32"]
        };
        for &layout in layouts {
            let mut entries = Vec::with_capacity(count as usize);
            let mut resolved = 0u32;
            for index in 0..count {
                let Some((target_rva, stack_args)) = decode(layout, bytes, pe, table_rva, index)
                else {
                    break;
                };
                let names = functions.get(&target_rva).map_or(&[][..], Vec::as_slice);
                if !names.is_empty() {
                    resolved += 1;
                }
                let (name, candidates) = name_entry(names, spec.service_prefixes);
                entries.push(Syscall {
                    number: spec.number_base + index,
                    name,
                    candidates,
                    target_rva,
                    target_executable: rva_executable(pe, target_rva),
                    stack_args,
                    stub: None,
                    status: "unproven".into(),
                });
            }
            let complete = entries.len() == count as usize;
            let proven = resolved as usize * 1000 >= count as usize * MIN_RESOLVED_PER_MILLE;
            if complete && proven {
                out.push(SyscallTable {
                    table: spec.table.into(),
                    table_symbol: spec.table_symbol.into(),
                    table_rva,
                    limit_symbol: spec.limit_symbol.into(),
                    count,
                    number_base: spec.number_base,
                    layout: layout.into(),
                    resolved,
                    pdb_identity: codeview_identity(pe),
                    image_version: file_version(bytes),
                    stub_images: Vec::new(),
                    entries,
                });
                break;
            }
        }
    }
    out
}

/// One `Nt*` export of a stub image that loads a number.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StubFound {
    pub export: String,
    pub reaches_syscall: bool,
}

/// A user-mode stub image (ntdll, win32u): its file version and, per number, the exports
/// that load it (x64 stubs begin `mov r10, rcx` (4C 8B D1) then `mov eax, imm32` (B8)).
pub struct StubScan {
    pub version: Option<String>,
    pub by_number: BTreeMap<u32, Vec<StubFound>>,
}

pub fn scan_stubs(bytes: &[u8]) -> Result<StubScan> {
    let pe = PE::parse(bytes).context("parse PE")?;
    if pe.header.coff_header.machine != 0x8664 {
        bail!("only x64 stub images are read (mov r10, rcx; mov eax, N)");
    }
    let mut by_number: BTreeMap<u32, Vec<StubFound>> = BTreeMap::new();
    for export in &pe.exports {
        let Some(name) = export.name else { continue };
        if !name.starts_with("Nt") || export.rva == 0 {
            continue;
        }
        let Some(offset) = u32::try_from(export.rva)
            .ok()
            .and_then(|rva| rva_to_offset(&pe, rva))
        else {
            continue;
        };
        let Some(code) = bytes.get(offset..offset + 8) else {
            continue;
        };
        if code[..4] != [0x4C, 0x8B, 0xD1, 0xB8] {
            continue;
        }
        let number = u32::from_le_bytes([code[4], code[5], code[6], code[7]]);
        let tail = bytes
            .get(offset + 8..offset + 8 + STUB_SYSCALL_WINDOW)
            .unwrap_or_default();
        let reaches_syscall = tail.windows(2).any(|w| w == [0x0F, 0x05]);
        by_number.entry(number).or_default().push(StubFound {
            export: name.to_string(),
            reaches_syscall,
        });
    }
    Ok(StubScan {
        version: file_version(bytes),
        by_number,
    })
}

#[derive(Default, Debug, PartialEq, Eq)]
pub struct Corroboration {
    pub matched: usize,
    pub named_by_stub: usize,
    pub conflicts: usize,
    pub kernel_only: usize,
}

/// Record what one stub image says about each entry of `table`. A folded entry whose stub
/// export is one of its candidates takes that name. Which entries end up verified is
/// decided by `build_proofs`, from all nine obligations.
pub fn corroborate(table: &mut SyscallTable, image: &str, scan: &StubScan) -> Corroboration {
    let mut result = Corroboration::default();
    let same_build = match (&table.image_version, &scan.version) {
        (Some(k), Some(s)) => build_of(k) == build_of(s),
        _ => false,
    };
    table.stub_images.retain(|i| i.image != image);
    table.stub_images.push(StubImage {
        image: image.to_string(),
        version: scan.version.clone(),
        same_build,
    });
    for entry in &mut table.entries {
        let found = scan
            .by_number
            .get(&entry.number)
            .map_or(&[][..], Vec::as_slice);
        let Some(first) = found.first() else {
            entry.stub = None;
            result.kernel_only += 1;
            continue;
        };
        let unique = found.len() == 1;
        entry.stub = Some(StubCheck {
            image: image.to_string(),
            export: first.export.clone(),
            reaches_syscall: first.reaches_syscall,
            unique,
        });
        if entry.name.as_deref() == Some(first.export.as_str()) {
            result.matched += 1;
        } else if entry.name.is_none() && entry.candidates.contains(&first.export) {
            entry.name = Some(first.export.clone());
            result.matched += 1;
            result.named_by_stub += 1;
        } else {
            result.conflicts += 1;
        }
    }
    result
}

fn obligation(name: &str, satisfied: bool, detail: String) -> ProofObligation {
    ProofObligation {
        name: name.into(),
        satisfied,
        detail,
    }
}

/// Rebuild this pass's evidence, claims, proofs and conflicts from the tables, replacing
/// whatever an earlier run put there, and set every entry's status from its proof.
#[expect(
    clippy::too_many_lines,
    reason = "rebuilds all syscall table evidence, claims, proofs, and conflicts together"
)]
pub fn build_proofs(db: &mut Database) {
    db.evidence.retain(|e| !e.id.starts_with(ID_PREFIX));
    db.claims.retain(|c| !c.id.starts_with(ID_PREFIX));
    db.proofs.retain(|p| !p.id.starts_with(ID_PREFIX));
    db.conflicts.retain(|c| !c.id.starts_with(ID_PREFIX));
    let mut evidence = Vec::new();
    let mut claims = Vec::new();
    let mut proofs = Vec::new();
    let mut conflicts = Vec::new();
    for table in &mut db.syscall_tables {
        let layout_ok =
            table.resolved as usize * 1000 >= table.count as usize * MIN_RESOLVED_PER_MILLE;
        let stub_image = table.stub_images.last().cloned();
        for entry in &mut table.entries {
            let id = format!("{ID_PREFIX}{}:0x{:04X}", table.table, entry.number);
            let mut evidence_ids = vec![format!("{id}:table")];
            evidence.push(Evidence {
                id: format!("{id}:table"),
                kind: EvidenceKind::PeMetadata,
                tool: EvidenceTool::Windissect,
                rule_id: "syscall-table-entry".into(),
                rule_version: 1,
                location: EvidenceLocation {
                    rva: table
                        .table_rva
                        .checked_add((entry.number - table.number_base) * 4),
                    ..EvidenceLocation::default()
                },
                observation: EvidenceObservation::SyscallTableEntry {
                    table: table.table.clone(),
                    number: entry.number,
                    target_rva: entry.target_rva,
                    layout: table.layout.clone(),
                },
            });
            let pdb_names: Vec<String> = match &entry.name {
                Some(n) if entry.candidates.is_empty() => vec![n.clone()],
                _ => entry.candidates.clone(),
            };
            let named_start = entry
                .name
                .as_ref()
                .is_some_and(|n| pdb_names.iter().any(|p| p == n));
            if let Some(name) = entry.name.as_ref().filter(|_| named_start) {
                evidence_ids.push(format!("{id}:pdb"));
                evidence.push(Evidence {
                    id: format!("{id}:pdb"),
                    kind: EvidenceKind::PdbRecord,
                    tool: EvidenceTool::Pdb,
                    rule_id: "pdb-function-start".into(),
                    rule_version: 1,
                    location: EvidenceLocation {
                        rva: Some(entry.target_rva),
                        ..EvidenceLocation::default()
                    },
                    observation: EvidenceObservation::PdbFunctionStart {
                        name: name.clone(),
                        rva: entry.target_rva,
                    },
                });
            }
            let stub = entry.stub.clone();
            if let Some(s) = &stub {
                evidence_ids.push(format!("{id}:stub"));
                evidence.push(Evidence {
                    id: format!("{id}:stub"),
                    kind: EvidenceKind::Instruction,
                    tool: EvidenceTool::Windissect,
                    rule_id: "syscall-stub".into(),
                    rule_version: 1,
                    location: EvidenceLocation::default(),
                    observation: EvidenceObservation::SyscallStub {
                        image: s.image.clone(),
                        export: s.export.clone(),
                        number: entry.number,
                        reaches_syscall: s.reaches_syscall,
                    },
                });
            }
            let stub_names_it = stub
                .as_ref()
                .is_some_and(|s| entry.name.as_deref() == Some(s.export.as_str()));
            let same_build = stub_image.as_ref().is_some_and(|i| i.same_build);
            let obligations = vec![
                obligation(
                    "pdb-identity",
                    table.pdb_identity.is_some(),
                    table.pdb_identity.clone().map_or_else(
                        || "the image has no CodeView record".into(),
                        |i| format!("CodeView {i}, matched by extract"),
                    ),
                ),
                obligation(
                    "table-layout-proven",
                    layout_ok,
                    format!(
                        "{} resolves {} of {} entries to PDB function starts",
                        table.layout, table.resolved, table.count
                    ),
                ),
                obligation(
                    "number-in-limit",
                    entry.number - table.number_base < table.count,
                    format!("{} = {}", table.limit_symbol, table.count),
                ),
                obligation(
                    "target-executable",
                    entry.target_executable,
                    format!("target RVA 0x{:X}", entry.target_rva),
                ),
                obligation(
                    "target-named-function-start",
                    named_start,
                    match (&entry.name, entry.candidates.len()) {
                        (Some(n), 0) => format!("{n} starts at RVA 0x{:X}", entry.target_rva),
                        (Some(n), k) => format!("{n} is one of {k} folded names at the target"),
                        (None, 0) => "no PDB function starts at the target".into(),
                        (None, k) => format!("{k} folded names; no stub has picked one"),
                    },
                ),
                obligation(
                    "stub-loads-number",
                    stub_names_it,
                    stub.as_ref().map_or_else(
                        || "no stub image compared, or none loads this number".into(),
                        |s| format!("{}!{} loads 0x{:X}", s.image, s.export, entry.number),
                    ),
                ),
                obligation(
                    "stub-reaches-syscall",
                    stub.as_ref().is_some_and(|s| s.reaches_syscall),
                    "syscall (0F 05) within the stub".into(),
                ),
                obligation(
                    "stub-unique",
                    stub.as_ref().is_some_and(|s| s.unique),
                    "exactly one export loads this number".into(),
                ),
                obligation(
                    "same-build",
                    same_build,
                    format!(
                        "kernel {} / stub {}",
                        table.image_version.as_deref().unwrap_or("?"),
                        stub_image
                            .as_ref()
                            .and_then(|i| i.version.as_deref())
                            .unwrap_or("none compared")
                    ),
                ),
            ];
            let passed = obligations.iter().all(|o| o.satisfied);
            let conflict = stub.is_some() && !stub_names_it;
            entry.status = if passed {
                "verified".into()
            } else if conflict {
                "conflict".into()
            } else if stub_image.is_some() && stub.is_none() {
                "kernel-only".into()
            } else {
                "unproven".into()
            };
            proofs.push(Proof {
                id: format!("{id}:proof"),
                rule_id: RULE.into(),
                rule_version: 1,
                passed,
                obligations,
            });
            if conflict {
                conflicts.push(Conflict {
                    id: format!("{id}:conflict"),
                    claim_ids: vec![id.clone()],
                    reason: format!(
                        "the kernel table names {}, the stub {}",
                        entry.name.as_deref().unwrap_or("no single service"),
                        stub.as_ref().map_or("", |s| s.export.as_str())
                    ),
                    resolved: false,
                });
            }
            claims.push(Claim {
                id: id.clone(),
                subject: ClaimSubject::Syscall {
                    table: table.table.clone(),
                    number: entry.number,
                    name: entry.name.clone().unwrap_or_default(),
                    target_rva: entry.target_rva,
                },
                status: if passed {
                    ClaimStatus::Corroborated
                } else if entry.name.is_none() {
                    ClaimStatus::Candidate
                } else {
                    ClaimStatus::Observed
                },
                usability: if passed {
                    Usability::Verified
                } else {
                    Usability::MetadataOnly
                },
                evidence_ids,
                proof_id: Some(format!("{id}:proof")),
            });
        }
    }
    db.evidence.extend(evidence);
    db.claims.extend(claims);
    db.proofs.extend(proofs);
    db.conflicts.extend(conflicts);
}

/// `windissect syscalls --ir <ir> [--stubs ntdll.dll|win32u.dll]... [--out <ir>]`: print the
/// IR's service tables; with stub images, check every entry against them, rebuild the
/// proofs and write the IR.
pub fn command(ir: &Path, stubs: &[std::path::PathBuf], out: Option<&Path>) -> Result<()> {
    let mut db: Database = crate::load_ir(ir)?;
    if db.syscall_tables.is_empty() {
        bail!(
            "{} has no service tables: extract ntoskrnl.exe or win32k.sys with its PDB",
            ir.display()
        );
    }
    for path in stubs {
        let bytes = std::fs::read(path).with_context(|| format!("read {}", path.display()))?;
        let scan = scan_stubs(&bytes).with_context(|| format!("{}", path.display()))?;
        let image = path.file_name().map_or_else(
            || path.display().to_string(),
            |n| n.to_string_lossy().into_owned(),
        );
        // ntdll's stubs load nt numbers, win32u's win32k numbers: compare each stub image
        // with the table its numbers fall in.
        let Some(&first) = scan.by_number.keys().next() else {
            bail!("{image} has no Nt* system call stubs");
        };
        let wanted = if first >= WIN32K_BASE { "win32k" } else { "nt" };
        let Some(table) = db.syscall_tables.iter_mut().find(|t| t.table == wanted) else {
            println!("{image}: stubs for the {wanted} table, which this IR does not have");
            continue;
        };
        let r = corroborate(table, &image, &scan);
        println!(
            "{image} vs {}: {} names agree ({} settled by the stub), {} conflicting, {} without a stub",
            table.table_symbol, r.matched, r.named_by_stub, r.conflicts, r.kernel_only
        );
    }
    build_proofs(&mut db);
    for table in &db.syscall_tables {
        let mut tally: BTreeMap<&str, usize> = BTreeMap::new();
        for e in &table.entries {
            *tally.entry(e.status.as_str()).or_default() += 1;
        }
        println!(
            "\n{} ({}, {} entries, layout {}, {} resolved, kernel {}): {}",
            table.table_symbol,
            table.table,
            table.count,
            table.layout,
            table.resolved,
            table.image_version.as_deref().unwrap_or("?"),
            tally
                .iter()
                .map(|(s, n)| format!("{n} {s}"))
                .collect::<Vec<_>>()
                .join(", ")
        );
        for e in &table.entries {
            let name = e
                .name
                .clone()
                .unwrap_or_else(|| format!("<one of: {}>", e.candidates.join(", ")));
            let stub = match &e.stub {
                Some(s) if Some(&s.export) != e.name.as_ref() => format!("  (stub: {})", s.export),
                _ => String::new(),
            };
            println!(
                "  0x{:04X}  {:<11} RVA 0x{:08X}  {name}{stub}",
                e.number, e.status, e.target_rva
            );
        }
    }
    if !stubs.is_empty() {
        let target = out.unwrap_or(ir);
        crate::write_ir_atomic(target, &db, false)?;
        eprintln!("wrote {}", target.display());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(number: u32, name: Option<&str>, candidates: &[&str]) -> Syscall {
        Syscall {
            number,
            name: name.map(str::to_string),
            candidates: candidates.iter().map(|c| (*c).to_string()).collect(),
            target_rva: 0x2000 + number,
            target_executable: true,
            stack_args: None,
            stub: None,
            status: "unproven".into(),
        }
    }

    fn table(entries: Vec<Syscall>) -> SyscallTable {
        let count = u32::try_from(entries.len()).unwrap();
        SyscallTable {
            table: "nt".into(),
            table_symbol: "KiServiceTable".into(),
            table_rva: 0x1000,
            limit_symbol: "KiServiceLimit".into(),
            count,
            number_base: 0,
            layout: "rva32".into(),
            resolved: count,
            pdb_identity: Some("GUID+1".into()),
            image_version: Some("10.0.26100.7000".into()),
            stub_images: Vec::new(),
            entries,
        }
    }

    fn scan(version: &str, stubs: &[(u32, &str, bool)]) -> StubScan {
        let mut by_number: BTreeMap<u32, Vec<StubFound>> = BTreeMap::new();
        for (n, export, reaches) in stubs {
            by_number.entry(*n).or_default().push(StubFound {
                export: (*export).into(),
                reaches_syscall: *reaches,
            });
        }
        StubScan {
            version: Some(version.into()),
            by_number,
        }
    }

    fn status_of(db: &Database, number: u32) -> &str {
        &db.syscall_tables[0].entries[number as usize].status
    }

    #[test]
    fn folded_targets_get_candidates_not_a_guess() {
        let folded = [
            "?GetPnpProperty@NT_DISK@@UEAAJPEAXPEAPEAX@Z",
            "NtVdmControl",
            "NtCreateEventPair",
        ];
        assert_eq!(
            name_entry(&folded, &["Nt"]),
            (
                None,
                vec!["NtCreateEventPair".into(), "NtVdmControl".into()]
            )
        );
        assert_eq!(
            name_entry(&["NtClose", "SomeAlias"], &["Nt"]),
            (Some("NtClose".into()), Vec::new())
        );
        assert_eq!(
            name_entry(&["Helper"], &["Nt"]),
            (Some("Helper".into()), Vec::new())
        );
        assert_eq!(name_entry(&[], &["Nt"]), (None, Vec::new()));
    }

    #[test]
    fn verified_needs_every_obligation() {
        let mut db = Database {
            syscall_tables: vec![table(vec![
                entry(0, Some("NtAccessCheck"), &[]),
                entry(1, None, &["NtCreateEventPair", "NtVdmControl"]),
                entry(2, Some("NtClose"), &[]),
                entry(3, Some("NtOnlyKernel"), &[]),
                entry(4, Some("NtNoSyscall"), &[]),
                entry(5, Some("NtTwice"), &[]),
            ])],
            ..Database::default()
        };
        // Extracted alone: nothing is verified, every claim is unproven.
        build_proofs(&mut db);
        assert!(
            db.syscall_tables[0]
                .entries
                .iter()
                .all(|e| e.status == "unproven")
        );
        assert!(db.proven_claim_ids().is_empty());

        let stubs = scan(
            "10.0.26100.7019",
            &[
                (0, "NtAccessCheck", true),
                (1, "NtVdmControl", true),
                (2, "NtOpenFile", true),
                (4, "NtNoSyscall", false),
                (5, "NtTwice", true),
                (5, "NtTwiceAlias", true),
            ],
        );
        corroborate(&mut db.syscall_tables[0], "ntdll.dll", &stubs);
        build_proofs(&mut db);
        assert_eq!(status_of(&db, 0), "verified");
        assert_eq!(
            status_of(&db, 1),
            "verified",
            "the stub settles a folded target"
        );
        assert_eq!(
            db.syscall_tables[0].entries[1].name.as_deref(),
            Some("NtVdmControl")
        );
        assert_eq!(status_of(&db, 2), "conflict");
        assert_eq!(status_of(&db, 3), "kernel-only");
        assert_eq!(
            status_of(&db, 4),
            "unproven",
            "a stub that never reaches syscall"
        );
        assert_eq!(status_of(&db, 5), "unproven", "two exports load the number");
        let proven = db.proven_claim_ids();
        assert!(proven.contains("syscall:nt:0x0000") && proven.contains("syscall:nt:0x0001"));
        assert_eq!(proven.len(), 2);
        assert_eq!(db.conflicts.len(), 1);
        // Rebuilding replaces, never duplicates.
        build_proofs(&mut db);
        assert_eq!(db.claims.len(), 6);
    }

    #[test]
    fn another_build_verifies_nothing() {
        let mut db = Database {
            syscall_tables: vec![table(vec![entry(0, Some("NtAccessCheck"), &[])])],
            ..Database::default()
        };
        let stubs = scan("10.0.22631.4000", &[(0, "NtAccessCheck", true)]);
        corroborate(&mut db.syscall_tables[0], "ntdll.dll", &stubs);
        build_proofs(&mut db);
        assert_eq!(status_of(&db, 0), "unproven");
        let proof = &db.proofs[0];
        assert!(!proof.passed);
        assert!(
            proof
                .obligations
                .iter()
                .any(|o| o.name == "same-build" && !o.satisfied)
        );
    }

    #[test]
    fn versions_compare_by_build_not_revision() {
        assert_eq!(build_of("10.0.26100.7019"), build_of("10.0.26100.6584"));
        assert_ne!(build_of("10.0.26100.7019"), build_of("10.0.22631.7019"));
        assert!(scan_stubs(&[0u8; 64]).is_err());
    }
}

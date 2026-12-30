//! Phase C: Static Enrichment: disassembly, reloc-normalized body hashing,
//! call-graph construction, function size calculation, and Win32 import tracking.

use crate::descent;
use crate::model::{
    Capability, CapabilityStatus, Confidence, ControlFlowEdge, Coverage, Database,
    FunctionAnalysis, InstructionRecord, Kind, Provenance, Signature, StaticDataReference, Symbol,
};
use crate::stream::StreamPlan;
use anyhow::{Context, Result};
use iced_x86::{
    Decoder, DecoderOptions, FlowControl, Formatter, Instruction, IntelFormatter, Mnemonic, OpKind,
};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

/// Enrich the database using PE binary bytes.
/// Decoded instruction streams are kept in memory or spilled as `plan` decides (see `stream`).
pub fn enrich_database(db: &mut Database, pe_bytes: &[u8], plan: &mut StreamPlan) -> Result<()> {
    let pe = goblin::pe::PE::parse(pe_bytes).context("failed to parse PE headers")?;
    let bitness = match pe.header.coff_header.machine {
        0x014c => 32,
        0x8664 => 64,
        machine => anyhow::bail!(
            "static enrichment does not support PE machine 0x{machine:04X}; refusing to fabricate x86 analysis"
        ),
    };

    discover_by_descent(db, pe_bytes, &pe, bitness);
    discover_direct_call_targets(db, pe_bytes, &pe, bitness);
    discover_tail_jump_targets(db, pe_bytes, &pe, bitness);
    calculate_function_sizes(db, &pe);
    let analysis = analyze_functions(db, pe_bytes, &pe, bitness, plan)?;
    let attached_early = analysis.static_data_references;
    apply_analysis(db, analysis);
    // Streams that may leave memory had their static data attached as they were decoded.
    let static_data_references = if plan.moves_streams() {
        attached_early
    } else {
        attach_static_data(db, pe_bytes, &pe)
    };
    db.capabilities.push(Capability {
        id: "canonical-x86-instructions-cfg".into(),
        status: CapabilityStatus::Supported,
        analyzer: "enrich".into(),
        reason: format!("{} unique code RVAs decoded", db.functions.len()),
    });
    db.capabilities.push(Capability {
        id: "resolved-static-data".into(),
        status: CapabilityStatus::Supported,
        analyzer: "enrich".into(),
        reason: format!("{static_data_references} instruction data references carry bounded bytes"),
    });
    Ok(())
}

/// Follow control flow from every evidenced entry to find the functions it
/// calls and each body's contiguous extent. On x86 this is the main source of
/// both. On x64 the exception directory has already set exact extents, which
/// are kept; descent fills only the entries it left without one (leaf
/// functions, Guard CF targets, thunks).
fn discover_by_descent(db: &mut Database, pe_bytes: &[u8], pe: &goblin::pe::PE<'_>, bitness: u32) {
    if db
        .symbols
        .iter()
        .any(|symbol| symbol.provenance == Provenance::Pdb)
    {
        return;
    }

    let seeds = db
        .symbols
        .iter()
        .filter(|symbol| symbol.rva != 0 && symbol.is_code && symbol.forwarder.is_none())
        .map(|symbol| symbol.rva)
        .collect::<BTreeSet<_>>();
    let discovery = descent::discover(pe_bytes, pe, bitness, &seeds);

    for symbol in &mut db.symbols {
        if symbol.size == 0
            && let Some(&extent) = discovery.extents.get(&symbol.rva)
        {
            symbol.size = extent;
        }
    }
    let new_entries = discovery
        .call_targets
        .iter()
        .map(|rva| (*rva, Provenance::PeCallTarget))
        .chain(
            discovery
                .tail_targets
                .iter()
                .map(|rva| (*rva, Provenance::PeTailTarget)),
        );
    for (rva, provenance) in new_entries {
        let mut symbol = candidate_symbol(pe.image_base, rva, provenance);
        symbol.size = discovery.extents.get(&rva).copied().unwrap_or(0);
        db.symbols.push(symbol);
    }
}

/// An anonymous code entry recovered without a PDB. The entry is evidenced;
/// the name is a placeholder and the extent, if any, is filled in later.
fn candidate_symbol(image_base: u64, rva: u32, provenance: Provenance) -> Symbol {
    let name = format!("sub_{rva:08X}");
    Symbol {
        id: name.clone(),
        mangled: name,
        demangled: None,
        vaddr: image_base + u64::from(rva),
        rva,
        ordinal: None,
        size: 0,
        procedure_size: None,
        is_code: true,
        forwarder: None,
        body_hash: String::new(),
        shape_hash: String::new(),
        exported: false,
        library: false,
        kind: Kind::CFunc,
        coverage: Coverage::Auto,
        provenance,
        confidence: Confidence::Likely,
        sig: Signature::default(),
        callers: Vec::new(),
        calls: Vec::new(),
        imports: Vec::new(),
    }
}

/// Follow a direct jump only when it is the first instruction at an already
/// evidenced anonymous entry point. This identifies tail-call/thunk targets
/// without treating ordinary intra-function branches as function starts.
fn discover_tail_jump_targets(
    db: &mut Database,
    pe_bytes: &[u8],
    pe: &goblin::pe::PE<'_>,
    bitness: u32,
) {
    if db
        .symbols
        .iter()
        .any(|symbol| symbol.provenance == Provenance::Pdb)
    {
        return;
    }

    let mut known_rvas = db
        .symbols
        .iter()
        .filter(|symbol| symbol.rva != 0)
        .map(|symbol| symbol.rva)
        .collect::<BTreeSet<_>>();
    let mut candidates = BTreeSet::new();
    for symbol in db.symbols.iter().filter(|symbol| {
        matches!(
            symbol.provenance,
            Provenance::PeCallTarget | Provenance::PeGuardCf
        ) && symbol.is_code
    }) {
        let Some(file_offset) = rva_to_offset(pe, symbol.vaddr) else {
            continue;
        };
        let file_end = file_offset.saturating_add(15).min(pe_bytes.len());
        let Some(bytes) = pe_bytes.get(file_offset..file_end) else {
            continue;
        };
        let mut decoder = Decoder::with_ip(bitness, bytes, symbol.vaddr, DecoderOptions::NONE);
        let instruction = decoder.decode();
        if instruction.flow_control() == FlowControl::UnconditionalBranch
            && matches!(
                instruction.op0_kind(),
                OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
            )
            && let Some(target) = instruction.near_branch_target().checked_sub(pe.image_base)
            && let Ok(rva) = u32::try_from(target)
            && !known_rvas.contains(&rva)
            && rva_is_executable(pe, rva)
        {
            candidates.insert(rva);
        }
    }

    for rva in candidates {
        known_rvas.insert(rva);
        db.symbols.push(candidate_symbol(
            pe.image_base,
            rva,
            Provenance::PeTailTarget,
        ));
    }
}

/// Add anonymous candidate functions reached by direct calls from exact unwind
/// bodies. A direct target is strong code-entry evidence, but linear decoding
/// alone does not prove reachability of every decoded instruction, so these
/// remain `Likely` rather than `Certain`.
fn discover_direct_call_targets(
    db: &mut Database,
    pe_bytes: &[u8],
    pe: &goblin::pe::PE<'_>,
    bitness: u32,
) {
    if db
        .symbols
        .iter()
        .any(|symbol| symbol.provenance == Provenance::Pdb)
    {
        return;
    }

    let mut known_rvas = db
        .symbols
        .iter()
        .filter(|symbol| symbol.rva != 0)
        .map(|symbol| symbol.rva)
        .collect::<BTreeSet<_>>();
    let mut candidates = BTreeSet::new();
    for symbol in db.symbols.iter().filter(|symbol| {
        symbol.procedure_size == Some(symbol.size) && symbol.size != 0 && symbol.is_code
    }) {
        let Some(file_offset) = rva_to_offset(pe, symbol.vaddr) else {
            continue;
        };
        let Some(file_end) = file_offset.checked_add(symbol.size as usize) else {
            continue;
        };
        let Some(bytes) = pe_bytes.get(file_offset..file_end) else {
            continue;
        };
        candidates.extend(direct_call_target_rvas(
            bytes,
            bitness,
            symbol.vaddr,
            pe.image_base,
        ));
    }

    for rva in candidates {
        if known_rvas.contains(&rva) || !rva_is_executable(pe, rva) {
            continue;
        }
        known_rvas.insert(rva);
        db.symbols.push(candidate_symbol(
            pe.image_base,
            rva,
            Provenance::PeCallTarget,
        ));
    }
}

fn direct_call_target_rvas(
    bytes: &[u8],
    bitness: u32,
    start_vaddr: u64,
    image_base: u64,
) -> BTreeSet<u32> {
    let mut targets = BTreeSet::new();
    let mut decoder = Decoder::with_ip(bitness, bytes, start_vaddr, DecoderOptions::NONE);
    while decoder.can_decode() {
        let instruction = decoder.decode();
        if instruction.flow_control() == FlowControl::Call
            && matches!(
                instruction.op0_kind(),
                OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
            )
            && let Some(rva) = instruction.near_branch_target().checked_sub(image_base)
            && let Ok(rva) = u32::try_from(rva)
        {
            targets.insert(rva);
        }
    }
    targets
}

fn rva_is_executable(pe: &goblin::pe::PE<'_>, rva: u32) -> bool {
    pe.sections.iter().any(|section| {
        let extent = section.virtual_size.max(section.size_of_raw_data);
        rva >= section.virtual_address
            && rva < section.virtual_address.saturating_add(extent)
            && section.characteristics & goblin::pe::section_table::IMAGE_SCN_MEM_EXECUTE != 0
    })
}

struct Enrichment {
    call_edges: Vec<(usize, usize)>,
    symbol_imports: Vec<(usize, String)>,
    functions: Vec<FunctionAnalysis>,
    /// Data references attached while decoding (only when streams may leave memory).
    static_data_references: usize,
}

struct DecodedBody {
    normalized: Vec<u8>,
    shape: Vec<u8>,
    calls: BTreeSet<usize>,
    imports: BTreeSet<String>,
    instructions: Vec<InstructionRecord>,
    cfg_edges: Vec<ControlFlowEdge>,
    instruction_count: usize,
    first_mnemonic: Mnemonic,
}

/// Import address table slots by virtual address, as `DLL!Name`: the slot is what code calls
/// through. goblin's `Import::rva` is the hint/name entry; the slot's RVA is `Import::offset`.
fn import_slots(pe: &goblin::pe::PE<'_>, pe_bytes: &[u8]) -> BTreeMap<u64, String> {
    let mut slots: BTreeMap<u64, String> = pe
        .imports
        .iter()
        .map(|import| {
            (
                pe.image_base + import.offset as u64,
                format!("{}!{}", import.dll, import.name),
            )
        })
        .collect();
    delay_import_slots(pe, pe_bytes, &mut slots);
    slots
}

/// Delay-loaded imports, which goblin does not list. Stops at the first entry that does not
/// parse, so a damaged directory costs names and never the run.
fn delay_import_slots(pe: &goblin::pe::PE<'_>, pe_bytes: &[u8], slots: &mut BTreeMap<u64, String>) {
    const DESCRIPTOR_SIZE: u64 = 32;
    const MAX_NAME: usize = 4096;
    let Some(directory) = pe
        .header
        .optional_header
        .as_ref()
        .and_then(|header| header.data_directories.get_delay_import_descriptor())
    else {
        return;
    };
    let at = |vaddr: u64, size: usize| {
        let start = rva_to_offset(pe, vaddr)?;
        pe_bytes.get(start..start.checked_add(size)?)
    };
    let read_u32 = |vaddr: u64| Some(u32::from_le_bytes(at(vaddr, 4)?.try_into().ok()?));
    let read_name = |vaddr: u64| {
        let rest = pe_bytes.get(rva_to_offset(pe, vaddr)?..)?;
        let end = rest.iter().take(MAX_NAME).position(|&byte| byte == 0)?;
        Some(std::str::from_utf8(&rest[..end]).ok()?.to_string())
    };
    let entry_size: u64 = if pe.is_64 { 8 } else { 4 };
    let ordinal_flag: u64 = if pe.is_64 { 1 << 63 } else { 1 << 31 };
    for index in 0..u64::from(directory.size) / DESCRIPTOR_SIZE {
        let descriptor =
            pe.image_base + u64::from(directory.virtual_address) + index * DESCRIPTOR_SIZE;
        let field = |offset: u64| read_u32(descriptor + offset);
        let (Some(attributes), Some(name), Some(iat), Some(names)) =
            (field(0), field(4), field(12), field(16))
        else {
            return;
        };
        if name == 0 || iat == 0 || names == 0 {
            return;
        }
        // Bit 0 clear is the pre-VC7 form, whose fields are virtual addresses, not RVAs.
        let base = if attributes & 1 == 1 {
            pe.image_base
        } else {
            0
        };
        let Some(dll) = read_name(base + u64::from(name)) else {
            return;
        };
        for slot in 0u64.. {
            let entry = base + u64::from(names) + slot * entry_size;
            let value = if pe.is_64 {
                at(entry, 8)
                    .and_then(|bytes| bytes.try_into().ok())
                    .map(u64::from_le_bytes)
            } else {
                read_u32(entry).map(u64::from)
            };
            let Some(value) = value.filter(|&value| value != 0) else {
                break;
            };
            let import = if value & ordinal_flag != 0 {
                format!("ORDINAL {}", value & 0xFFFF)
            } else {
                // The name follows a two-byte hint.
                match read_name(base + value + 2) {
                    Some(import) => import,
                    None => break,
                }
            };
            slots.insert(
                base + u64::from(iat) + slot * entry_size,
                format!("{dll}!{import}"),
            );
        }
    }
}

fn analyze_functions(
    db: &mut Database,
    pe_bytes: &[u8],
    pe: &goblin::pe::PE<'_>,
    bitness: u32,
    plan: &mut StreamPlan,
) -> Result<Enrichment> {
    const BATCH: usize = 1 << 15;
    let vaddr_to_index = db
        .symbols
        .iter()
        .enumerate()
        .filter(|(_, symbol)| symbol.vaddr != 0)
        .map(|(index, symbol)| (symbol.vaddr, index))
        .collect();
    // Names by address, for the position-independent body hash (see `decode_body`). The first
    // name at an address wins, so the choice does not depend on later aliases.
    let mut names = BTreeMap::<u64, String>::new();
    for symbol in &db.symbols {
        if symbol.vaddr != 0 {
            names
                .entry(symbol.vaddr)
                .or_insert_with(|| symbol.id.clone());
        }
    }
    let iat_map = import_slots(pe, pe_bytes);
    let mut aliases_by_rva = BTreeMap::<u32, Vec<String>>::new();
    for symbol in &db.symbols {
        if symbol.rva != 0 && symbol.is_code {
            aliases_by_rva
                .entry(symbol.rva)
                .or_default()
                .push(symbol.id.clone());
        }
    }
    let mut analyzed_rvas = BTreeSet::new();
    let mut enrichment = Enrichment {
        call_edges: Vec::new(),
        symbol_imports: Vec::new(),
        functions: Vec::new(),
        static_data_references: 0,
    };
    let attach_early = plan.moves_streams();
    // Which symbol decodes the full analysis for its RVA: the first one, as before.
    let collect = db
        .symbols
        .iter()
        .map(|symbol| {
            symbol.rva != 0
                && symbol.vaddr != 0
                && symbol.size != 0
                && symbol.is_code
                && symbol.forwarder.is_none()
                && analyzed_rvas.insert(symbol.rva)
        })
        .collect::<Vec<_>>();
    // Bodies decode independently, so batches are decoded and hashed on every core and then
    // finalized in symbol order, which keeps the output identical to a serial run. Batching
    // bounds how many decoded bodies wait in memory at once.
    let mut start = 0;
    while start < db.symbols.len() {
        let end = (start + BATCH).min(db.symbols.len());
        let shared_plan = &*plan;
        let decoded = parallel_map(&db.symbols[start..end], |offset, symbol| {
            analyze_symbol(
                symbol,
                pe_bytes,
                pe,
                bitness,
                collect[start + offset],
                &vaddr_to_index,
                &names,
                &iat_map,
            )
            .map(|mut body| -> Result<_> {
                let body_hash = crate::hex::lower(&Sha256::digest(&body.normalized));
                let shape_hash = crate::hex::lower(&Sha256::digest(&body.shape));
                let attached = if attach_early {
                    attach_static_data_to(&mut body.instructions, pe_bytes, pe)
                } else {
                    0
                };
                let placement = if body.instructions.is_empty() {
                    crate::stream::Placement::Kept
                } else {
                    shared_plan.place(&mut body.instructions, &mut body.cfg_edges)?
                };
                Ok((body, body_hash, shape_hash, attached, placement))
            })
        });
        for (offset, result) in decoded.into_iter().enumerate() {
            if let Some(result) = result {
                let (body, body_hash, shape_hash, attached, placement) = result?;
                enrichment.static_data_references += attached;
                let spilled = plan.commit(placement)?;
                finalize_symbol(
                    db,
                    start + offset,
                    body,
                    body_hash,
                    shape_hash,
                    &aliases_by_rva,
                    &mut enrichment,
                    spilled,
                );
            }
        }
        start = end;
    }
    plan.finish()?;
    Ok(enrichment)
}

/// Maps `f(index, item)` over `items` on all cores, returning results in input order.
/// Work is handed out in small chunks so a few huge functions do not leave cores idle.
fn parallel_map<T: Sync, R: Send>(items: &[T], f: impl Fn(usize, &T) -> R + Sync) -> Vec<R> {
    use std::sync::atomic::{AtomicUsize, Ordering};
    const CHUNK: usize = 64;
    let threads = std::thread::available_parallelism()
        .map_or(1, std::num::NonZeroUsize::get)
        .min(items.len().div_ceil(CHUNK).max(1));
    if threads <= 1 {
        return items
            .iter()
            .enumerate()
            .map(|(i, item)| f(i, item))
            .collect();
    }
    let next = AtomicUsize::new(0);
    let mut parts = std::thread::scope(|scope| {
        let workers = (0..threads)
            .map(|_| {
                scope.spawn(|| {
                    let mut done = Vec::new();
                    loop {
                        let begin = next.fetch_add(CHUNK, Ordering::Relaxed);
                        if begin >= items.len() {
                            break done;
                        }
                        let stop = (begin + CHUNK).min(items.len());
                        let results = (begin..stop).map(|i| f(i, &items[i])).collect::<Vec<_>>();
                        done.push((begin, results));
                    }
                })
            })
            .collect::<Vec<_>>();
        workers
            .into_iter()
            .flat_map(|worker| worker.join().expect("decode worker panicked"))
            .collect::<Vec<_>>()
    });
    parts.sort_unstable_by_key(|(begin, _)| *begin);
    parts.into_iter().flat_map(|(_, results)| results).collect()
}

#[allow(clippy::too_many_arguments)]
fn analyze_symbol(
    symbol: &crate::model::Symbol,
    pe_bytes: &[u8],
    pe: &goblin::pe::PE<'_>,
    bitness: u32,
    collect_analysis: bool,
    vaddr_to_index: &BTreeMap<u64, usize>,
    names: &BTreeMap<u64, String>,
    iat_map: &BTreeMap<u64, String>,
) -> Option<DecodedBody> {
    let sym_vaddr = symbol.vaddr;
    let sym_size = usize::try_from(symbol.size).unwrap_or(0);
    if sym_vaddr == 0 || sym_size == 0 || !symbol.is_code || symbol.forwarder.is_some() {
        return None;
    }
    let file_offset = rva_to_offset(pe, sym_vaddr)?;
    let file_end = file_offset.checked_add(sym_size)?;
    if file_end > pe_bytes.len() {
        return None;
    }
    let fn_bytes = &pe_bytes[file_offset..file_end];
    Some(decode_body(
        fn_bytes,
        bitness,
        sym_vaddr,
        collect_analysis,
        pe.image_base,
        vaddr_to_index,
        names,
        iat_map,
    ))
}

/// What an address-bearing operand refers to, independent of where the image put it: an
/// offset inside the function itself, an import, a named symbol, or a named symbol plus an
/// offset (data inside a larger object, or an unnamed literal after a named one).
fn target_token(
    target: u64,
    function: std::ops::Range<u64>,
    names: &BTreeMap<u64, String>,
    iat_map: &BTreeMap<u64, String>,
) -> String {
    if function.contains(&target) {
        return format!("self+{:x}", target - function.start);
    }
    if let Some(import) = iat_map.get(&target) {
        return format!("iat:{import}");
    }
    match names.range(..=target).next_back() {
        Some((&start, name)) if start == target => format!("sym:{name}"),
        Some((&start, name)) => format!("sym:{name}+{:x}", target - start),
        None => "unknown".to_string(),
    }
}

/// `target_token` without names: what survives a build with no PDB.
fn shape_token(
    target: u64,
    function: std::ops::Range<u64>,
    iat_map: &BTreeMap<u64, String>,
) -> String {
    if function.contains(&target) {
        return format!("self+{:x}", target - function.start);
    }
    iat_map
        .get(&target)
        .map_or_else(|| "ext".to_string(), |import| format!("iat:{import}"))
}

/// Zero `size` bytes of `bytes` from `offset`, when they lie inside it.
fn mask(bytes: &mut [u8], offset: usize, size: usize) {
    let Some(end) = offset.checked_add(size) else {
        return;
    };
    if end > bytes.len() {
        return;
    }
    for byte in &mut bytes[offset..end] {
        *byte = 0;
    }
}

#[expect(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "single-pass instruction decoding and body/shape normalization"
)]
fn decode_body(
    fn_bytes: &[u8],
    bitness: u32,
    sym_vaddr: u64,
    collect_analysis: bool,
    image_base: u64,
    vaddr_to_index: &BTreeMap<u64, usize>,
    names: &BTreeMap<u64, String>,
    iat_map: &BTreeMap<u64, String>,
) -> DecodedBody {
    // A PDB symbol runs to the next symbol, so it includes the int3 padding MSVC puts between
    // functions; unwind data stops at the real end. The padding also depends on alignment, so
    // it moves with the layout. Trimming it gives the same body either way. Code that really
    // ends in int3 is trimmed the same way on both sides, so it still matches itself.
    let padded = fn_bytes.len();
    let mut end = padded;
    while end > 1 && fn_bytes[end - 1] == 0xCC {
        end -= 1;
    }
    let fn_bytes = &fn_bytes[..end];
    let function = sym_vaddr..sym_vaddr.saturating_add(padded as u64);
    let mut decoder = Decoder::with_ip(bitness, fn_bytes, sym_vaddr, DecoderOptions::NONE);
    let mut inst = Instruction::default();

    let mut normalized_bytes: Vec<u8> = Vec::new();
    let mut shape_bytes: Vec<u8> = Vec::new();
    let mut local_calls: BTreeSet<usize> = BTreeSet::new();
    let mut local_imports: BTreeSet<String> = BTreeSet::new();
    let mut inst_count = 0;
    let mut first_mnemonic = Mnemonic::INVALID;
    let mut instructions = Vec::new();
    let mut cfg_edges = Vec::new();
    let mut formatter = IntelFormatter::new();

    while decoder.can_decode() {
        decoder.decode_out(&mut inst);
        inst_count += 1;
        if inst_count == 1 {
            first_mnemonic = inst.mnemonic();
        }

        // Normalize instruction bytes for reloc-agnostic hashing
        let raw_len = inst.len();
        let Some(relative_end) = decoder.ip().checked_sub(sym_vaddr) else {
            break;
        };
        let Ok(instruction_end) = usize::try_from(relative_end) else {
            break;
        };
        let Some(instruction_start) = instruction_end.checked_sub(raw_len) else {
            break;
        };
        let inst_bytes = fn_bytes[instruction_start..instruction_end].to_vec();

        if collect_analysis {
            let rva = u32::try_from(inst.ip().saturating_sub(image_base)).unwrap_or(0);
            let next_rva = u32::try_from(decoder.ip().saturating_sub(image_base)).ok();
            let branch_target_rva = matches!(
                inst.op0_kind(),
                OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
            )
            .then(|| inst.near_branch_target().checked_sub(image_base))
            .flatten()
            .and_then(|target| u32::try_from(target).ok());
            let memory_target_rva = inst
                .is_ip_rel_memory_operand()
                .then(|| inst.ip_rel_memory_address().checked_sub(image_base))
                .flatten()
                .and_then(|target| u32::try_from(target).ok());
            if let Some(target) = branch_target_rva {
                cfg_edges.push(ControlFlowEdge {
                    from_rva: rva,
                    to_rva: target,
                    kind: format!("{:?}", inst.flow_control()).to_ascii_lowercase(),
                });
            }
            if matches!(
                inst.flow_control(),
                FlowControl::Next | FlowControl::Call | FlowControl::ConditionalBranch
            ) && let Some(target) = next_rva
            {
                cfg_edges.push(ControlFlowEdge {
                    from_rva: rva,
                    to_rva: target,
                    kind: "fallthrough".into(),
                });
            }
            let mut text = String::new();
            formatter.format(&inst, &mut text);
            instructions.push(InstructionRecord {
                rva,
                length: u8::try_from(inst.len()).unwrap_or(0),
                bytes: crate::hex::upper(&inst_bytes),
                mnemonic: format!("{:?}", inst.mnemonic()).to_ascii_lowercase(),
                text,
                flow: format!("{:?}", inst.flow_control()).to_ascii_lowercase(),
                branch_target_rva,
                memory_target_rva,
                data_reference: None,
            });
        }

        // Mask out RIP-relative target displacements for call/jmp branches
        if inst.op0_kind() == OpKind::NearBranch64 || inst.op0_kind() == OpKind::NearBranch32 {
            let target = inst.near_branch_target();
            if inst.flow_control() == FlowControl::Call
                && let Some(&target_idx) = vaddr_to_index.get(&target)
            {
                local_calls.insert(target_idx);
            }
        } else if inst.op0_kind() == OpKind::Memory {
            let target = inst.memory_displacement64();
            // Check if target is an IAT entry
            if let Some(import_name) = iat_map.get(&target) {
                local_imports.insert(import_name.clone());
            }
        }

        // The body hash must not change when only the image layout does: a call into a
        // function that moved, or a global that moved, is the same code. So a branch
        // displacement and a RIP-relative displacement are zeroed, and what they point at is
        // hashed by name instead (`target_token`), which still changes when the target does.
        let offsets = decoder.get_constant_offsets(&inst);
        let mut hashed = inst_bytes.clone();
        let mut shape_tokens: Vec<String> = Vec::new();
        let near_branch = matches!(
            inst.op0_kind(),
            OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
        );
        if near_branch && offsets.has_immediate() {
            mask(
                &mut hashed,
                offsets.immediate_offset(),
                offsets.immediate_size(),
            );
            let token = target_token(inst.near_branch_target(), function.clone(), names, iat_map);
            shape_tokens.push(shape_token(
                inst.near_branch_target(),
                function.clone(),
                iat_map,
            ));
            hashed.extend_from_slice(token.as_bytes());
            hashed.push(0);
        }
        if inst.is_ip_rel_memory_operand() && offsets.has_displacement() {
            mask(
                &mut hashed,
                offsets.displacement_offset(),
                offsets.displacement_size(),
            );
            let token = target_token(
                inst.ip_rel_memory_address(),
                function.clone(),
                names,
                iat_map,
            );
            shape_tokens.push(shape_token(
                inst.ip_rel_memory_address(),
                function.clone(),
                iat_map,
            ));
            hashed.extend_from_slice(token.as_bytes());
            hashed.push(0);
        }
        // The masked instruction bytes are the prefix of `hashed`; the shape keeps them and
        // swaps the named tokens for nameless ones.
        shape_bytes.extend_from_slice(&hashed[..inst_bytes.len()]);
        for token in &shape_tokens {
            shape_bytes.extend_from_slice(token.as_bytes());
            shape_bytes.push(0);
        }
        normalized_bytes.extend_from_slice(&hashed);
    }

    DecodedBody {
        normalized: normalized_bytes,
        shape: shape_bytes,
        calls: local_calls,
        imports: local_imports,
        instructions,
        cfg_edges,
        instruction_count: inst_count,
        first_mnemonic,
    }
}

#[allow(clippy::too_many_arguments)]
fn finalize_symbol(
    db: &mut Database,
    index: usize,
    decoded: DecodedBody,
    body_hash: String,
    shape_hash: String,
    aliases_by_rva: &BTreeMap<u32, Vec<String>>,
    enrichment: &mut Enrichment,
    spilled: Option<crate::stream::SpilledStream>,
) {
    if decoded.instruction_count == 1 && decoded.first_mnemonic == Mnemonic::Jmp {
        db.symbols[index].kind = Kind::Thunk;
    }
    db.symbols[index].body_hash = body_hash;
    db.symbols[index].shape_hash = shape_hash;
    if !decoded.instructions.is_empty() {
        enrichment.functions.push(FunctionAnalysis {
            rva: db.symbols[index].rva,
            size: db.symbols[index].size,
            symbol_ids: aliases_by_rva
                .get(&db.symbols[index].rva)
                .cloned()
                .unwrap_or_else(|| vec![db.symbols[index].id.clone()]),
            instructions: decoded.instructions,
            cfg_edges: decoded.cfg_edges,
            spilled,
        });
    }
    for callee_idx in decoded.calls {
        enrichment.call_edges.push((index, callee_idx));
    }
    for import in decoded.imports {
        enrichment.symbol_imports.push((index, import));
    }
}

/// Adds the decoded call graph and imports to the symbols. A name already listed is
/// skipped, as a `contains` check would, but through sets: a Chromium-sized binary
/// has functions with hundreds of thousands of callers.
fn apply_analysis(db: &mut Database, enrichment: Enrichment) {
    use std::collections::{HashMap, HashSet};
    // Each distinct id gets a number, so a "symbol already lists this name" key is one u64.
    let mut numbers = HashMap::<String, u32>::new();
    let mut number = |id: &str| -> u32 {
        if let Some(&n) = numbers.get(id) {
            return n;
        }
        let n = u32::try_from(numbers.len()).expect("fewer than 2^32 symbol ids");
        numbers.insert(id.to_owned(), n);
        n
    };
    let key = |symbol: usize, id: u32| ((symbol as u64) << 32) | u64::from(id);
    let id_numbers = db
        .symbols
        .iter()
        .map(|symbol| number(&symbol.id))
        .collect::<Vec<_>>();
    let mut listed_calls = HashSet::<u64>::new();
    let mut listed_callers = HashSet::<u64>::new();
    for (index, symbol) in db.symbols.iter().enumerate() {
        for id in &symbol.calls {
            listed_calls.insert(key(index, number(id)));
        }
        for id in &symbol.callers {
            listed_callers.insert(key(index, number(id)));
        }
    }
    for (caller, callee) in enrichment.call_edges {
        if listed_calls.insert(key(caller, id_numbers[callee])) {
            let target_id = db.symbols[callee].id.clone();
            db.symbols[caller].calls.push(target_id);
        }
        if listed_callers.insert(key(callee, id_numbers[caller])) {
            let source_id = db.symbols[caller].id.clone();
            db.symbols[callee].callers.push(source_id);
        }
    }

    for (sym_idx, imp) in enrichment.symbol_imports {
        if !db.symbols[sym_idx].imports.contains(&imp) {
            db.symbols[sym_idx].imports.push(imp);
        }
    }

    db.functions = enrichment.functions;
}

fn attach_static_data(db: &mut Database, pe_bytes: &[u8], pe: &goblin::pe::PE<'_>) -> usize {
    db.functions
        .iter_mut()
        .map(|function| attach_static_data_to(&mut function.instructions, pe_bytes, pe))
        .sum()
}

/// Attaches bounded bytes to one function's non-code memory references; returns how many.
fn attach_static_data_to(
    instructions: &mut [InstructionRecord],
    pe_bytes: &[u8],
    pe: &goblin::pe::PE<'_>,
) -> usize {
    const UNRESOLVED_PREVIEW: usize = 32;
    const MAX_PROVEN_DUMP: usize = 256;

    let mut attached = 0;
    {
        for index in 0..instructions.len() {
            let Some(target_rva) = instructions[index].memory_target_rva else {
                continue;
            };
            let Some(section) = pe.sections.iter().find(|section| {
                let extent = section.virtual_size.max(section.size_of_raw_data);
                target_rva >= section.virtual_address
                    && target_rva < section.virtual_address.saturating_add(extent)
            }) else {
                continue;
            };
            if section.characteristics & goblin::pe::section_table::IMAGE_SCN_MEM_EXECUTE != 0 {
                continue;
            }
            let Some(delta) = target_rva.checked_sub(section.virtual_address) else {
                continue;
            };
            if delta >= section.size_of_raw_data {
                continue;
            }
            let Some(raw_offset) = section.pointer_to_raw_data.checked_add(delta) else {
                continue;
            };
            let Ok(file_offset) = usize::try_from(raw_offset) else {
                continue;
            };
            if file_offset >= pe_bytes.len() {
                continue;
            }

            let inferred = infer_byte_loop_size(instructions, index);
            let requested = inferred
                .as_ref()
                .map_or(UNRESOLVED_PREVIEW, |(size, _, _)| {
                    usize::try_from(*size).unwrap_or(MAX_PROVEN_DUMP)
                });
            let section_remaining = usize::try_from(section.size_of_raw_data - delta).unwrap_or(0);
            let available = section_remaining.min(pe_bytes.len() - file_offset);
            let preview_size = requested.min(MAX_PROVEN_DUMP).min(available);
            if preview_size == 0 {
                continue;
            }
            let bytes = pe_bytes[file_offset..file_offset + preview_size]
                .iter()
                .map(|byte| format!("{byte:02X}"))
                .collect::<Vec<_>>()
                .join(" ");
            let section_name = section
                .name()
                .ok()
                .filter(|name| !name.is_empty())
                .unwrap_or("<unnamed>")
                .to_owned();
            let (inferred_size, size_evidence_rva, size_source) = inferred
                .map_or((None, None, None), |(size, evidence, source)| {
                    (Some(size), Some(evidence), Some(source))
                });
            instructions[index].data_reference = Some(StaticDataReference {
                rva: target_rva,
                virtual_address: pe.image_base + u64::from(target_rva),
                section: section_name,
                file_offset: u64::from(raw_offset),
                inferred_size,
                size_source,
                size_evidence_rva,
                bytes,
                preview_size: u32::try_from(preview_size).unwrap_or(u32::MAX),
                truncated: inferred_size.is_some_and(|size| preview_size < size as usize),
            });
            attached += 1;
        }
    }
    attached
}

/// Recognize a byte-table loop whose back-edge is bounded by `cmp index, imm`.
/// This deliberately handles only the mechanically unambiguous jb/jbe forms.
fn infer_byte_loop_size(
    instructions: &[InstructionRecord],
    reference_index: usize,
) -> Option<(u32, u32, String)> {
    let reference_rva = instructions.get(reference_index)?.rva;
    let end = (reference_index + 32).min(instructions.len());
    let window = &instructions[reference_index..end];
    if !window
        .iter()
        .any(|instruction| instruction.text.contains("byte ptr"))
        || !window
            .iter()
            .any(|instruction| instruction.mnemonic == "add")
    {
        return None;
    }
    for pair in window.windows(2) {
        let compare = &pair[0];
        let branch = &pair[1];
        let Some(target) = branch.branch_target_rva else {
            continue;
        };
        if compare.mnemonic != "cmp" || target > reference_rva {
            continue;
        }
        let Some(size) = count_from_cmp_branch(&compare.text, &branch.mnemonic) else {
            continue;
        };
        if size == 0 || size > 1_048_576 {
            continue;
        }
        return Some((
            size,
            compare.rva,
            format!(
                "byte loop bound from {} + {} back-edge",
                compare.text, branch.mnemonic
            ),
        ));
    }
    None
}

fn count_from_cmp_branch(compare: &str, branch: &str) -> Option<u32> {
    let operand = compare.rsplit_once(',')?.1.trim();
    let limit = if let Some(hex) = operand.strip_suffix('h') {
        u32::from_str_radix(hex.trim_start_matches('0'), 16)
            .ok()
            .or_else(|| (hex.chars().all(|c| c == '0')).then_some(0))?
    } else if let Some(hex) = operand.strip_prefix("0x") {
        u32::from_str_radix(hex, 16).ok()?
    } else {
        operand.parse().ok()?
    };
    match branch {
        "jbe" | "jle" | "jna" | "jng" => limit.checked_add(1),
        "jb" | "jl" | "jnae" | "jnge" => Some(limit),
        _ => None,
    }
}

/// Calculate function sizes based on address spacing and PE section boundaries.
fn calculate_function_sizes(db: &mut Database, pe: &goblin::pe::PE) {
    let image_base = pe.image_base;

    // Collect all symbol addresses
    let mut addrs: Vec<(u64, usize)> = db
        .symbols
        .iter()
        .enumerate()
        .filter(|(_, s)| s.vaddr != 0 && s.is_code && s.forwarder.is_none())
        .map(|(i, s)| (s.vaddr, i))
        .collect();

    addrs.sort_by_key(|&(vaddr, _)| vaddr);

    for idx in 0..addrs.len() {
        let (vaddr, sym_i) = addrs[idx];
        let Ok(rva) = u32::try_from(vaddr.saturating_sub(image_base)) else {
            continue;
        };

        // Find containing PE section
        let sec_end = pe
            .sections
            .iter()
            .find(|sec| rva >= sec.virtual_address && rva < sec.virtual_address + sec.virtual_size)
            .map_or(vaddr + 64, |sec| {
                image_base + u64::from(sec.virtual_address) + u64::from(sec.virtual_size)
            });

        let next_vaddr = if idx + 1 < addrs.len() {
            addrs[idx + 1].0.min(sec_end)
        } else {
            sec_end
        };

        if db.symbols[sym_i].size == 0 && next_vaddr > vaddr {
            let computed_size =
                u32::try_from((next_vaddr - vaddr).min(u64::from(u32::MAX))).unwrap_or(u32::MAX);
            // Bound reasonable size (max 64KB per function)
            db.symbols[sym_i].size = computed_size.min(65536);
        }
    }
}

/// Helper to convert RVA / `VAddr` to file offset.
fn rva_to_offset(pe: &goblin::pe::PE, vaddr: u64) -> Option<usize> {
    let rva = u32::try_from(vaddr.saturating_sub(pe.image_base)).ok()?;
    for sec in &pe.sections {
        if rva >= sec.virtual_address && rva < sec.virtual_address + sec.virtual_size {
            let delta = rva - sec.virtual_address;
            if delta >= sec.size_of_raw_data {
                return None;
            }
            let offset = delta.checked_add(sec.pointer_to_raw_data)?;
            return usize::try_from(offset).ok();
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::{count_from_cmp_branch, decode_body, direct_call_target_rvas, import_slots};
    use std::collections::BTreeMap;

    /// `call <rel32>; mov rax, [rip+<disp32>]; ret`, at `at`, calling `callee` and reading `data`.
    fn body(at: u64, callee: u64, data: u64) -> Vec<u8> {
        let rel = i32::try_from(callee.wrapping_sub(at.wrapping_add(5)).cast_signed())
            .expect("test relative call fits in i32");
        let disp = i32::try_from(data.wrapping_sub(at.wrapping_add(12)).cast_signed())
            .expect("test RIP-relative disp fits in i32");
        let mut bytes = vec![0xE8];
        bytes.extend_from_slice(&rel.to_le_bytes());
        bytes.extend_from_slice(&[0x48, 0x8B, 0x05]);
        bytes.extend_from_slice(&disp.to_le_bytes());
        bytes.push(0xC3);
        bytes
    }

    fn hashed(at: u64, callee: (u64, &str), data: (u64, &str)) -> Vec<u8> {
        let names = BTreeMap::from([
            (callee.0, callee.1.to_string()),
            (data.0, data.1.to_string()),
        ]);
        let bytes = body(at, callee.0, data.0);
        decode_body(
            &bytes,
            64,
            at,
            false,
            0x1_8000_0000,
            &BTreeMap::new(),
            &names,
            &BTreeMap::new(),
        )
        .normalized
    }

    /// A PE32+ image with one section holding an import directory at 0x1000 and a delay
    /// import directory at 0x1100, each naming one function and one ordinal.
    fn image_with_imports() -> Vec<u8> {
        fn put(image: &mut [u8], at: usize, bytes: &[u8]) {
            image[at..at + bytes.len()].copy_from_slice(bytes);
        }
        let mut image = vec![0u8; 0x600];
        put(&mut image, 0, b"MZ");
        put(&mut image, 0x3C, &0x80u32.to_le_bytes());
        put(&mut image, 0x80, b"PE\0\0");
        put(&mut image, 0x84, &0x8664u16.to_le_bytes());
        put(&mut image, 0x86, &1u16.to_le_bytes());
        put(&mut image, 0x94, &240u16.to_le_bytes());
        put(&mut image, 0x96, &0x2022u16.to_le_bytes());
        let optional = 0x98;
        put(&mut image, optional, &0x20Bu16.to_le_bytes());
        put(&mut image, optional + 24, &0x1_8000_0000u64.to_le_bytes());
        put(&mut image, optional + 32, &0x1000u32.to_le_bytes());
        put(&mut image, optional + 36, &0x200u32.to_le_bytes());
        put(&mut image, optional + 56, &0x2000u32.to_le_bytes());
        put(&mut image, optional + 60, &0x200u32.to_le_bytes());
        put(&mut image, optional + 108, &16u32.to_le_bytes());
        for (directory, rva, size) in [(1usize, 0x1000u32, 40u32), (13, 0x1100, 64)] {
            put(
                &mut image,
                optional + 112 + directory * 8,
                &rva.to_le_bytes(),
            );
            put(
                &mut image,
                optional + 116 + directory * 8,
                &size.to_le_bytes(),
            );
        }
        let section = optional + 240;
        put(&mut image, section, b".rdata");
        for (field, value) in [(8, 0x400u32), (12, 0x1000), (16, 0x400), (20, 0x200)] {
            put(&mut image, section + field, &value.to_le_bytes());
        }
        put(&mut image, section + 36, &0x4000_0040u32.to_le_bytes());

        let file = |rva: u32| rva as usize - 0x1000 + 0x200;
        // Import: lookup table, name, address table.
        for (field, value) in [(0, 0x1040u32), (12, 0x1080), (16, 0x1060)] {
            put(&mut image, file(0x1000) + field, &value.to_le_bytes());
        }
        // Delay import: RVA-based, name, address table, name table.
        for (field, value) in [(0, 1u32), (4, 0x1180), (12, 0x1160), (16, 0x1140)] {
            put(&mut image, file(0x1100) + field, &value.to_le_bytes());
        }
        for (lookup, address, hint) in [(0x1040, 0x1060, 0x10A0u64), (0x1140, 0x1160, 0x11A0)] {
            for table in [lookup, address] {
                put(&mut image, file(table), &hint.to_le_bytes());
                put(&mut image, file(table) + 8, &(1u64 << 63 | 7).to_le_bytes());
            }
        }
        put(&mut image, file(0x1080), b"KERNEL32.dll\0");
        put(&mut image, file(0x10A2), b"CloseHandle\0");
        put(&mut image, file(0x1180), b"USER32.dll\0");
        put(&mut image, file(0x11A2), b"GetDC\0");
        image
    }

    #[test]
    fn import_slots_are_where_code_calls_through() {
        let image = image_with_imports();
        let pe = goblin::pe::PE::parse(&image).unwrap();
        let slots = import_slots(&pe, &image);
        let base = 0x1_8000_0000u64;
        assert_eq!(
            slots,
            BTreeMap::from([
                (base + 0x1060, "KERNEL32.dll!CloseHandle".to_string()),
                (base + 0x1068, "KERNEL32.dll!ORDINAL 7".to_string()),
                (base + 0x1160, "USER32.dll!GetDC".to_string()),
                (base + 0x1168, "USER32.dll!ORDINAL 7".to_string()),
            ])
        );

        // `call [rip+disp]; ret` through the CloseHandle slot.
        let at = base + 0x2000;
        let mut bytes = vec![0xFF, 0x15];
        bytes.extend_from_slice(
            &(base + 0x1060)
                .wrapping_sub(at + 6)
                .cast_signed()
                .to_le_bytes()[..4],
        );
        bytes.push(0xC3);
        let body = decode_body(
            &bytes,
            64,
            at,
            false,
            base,
            &BTreeMap::new(),
            &BTreeMap::new(),
            &slots,
        );
        assert_eq!(
            body.imports.into_iter().collect::<Vec<_>>(),
            ["KERNEL32.dll!CloseHandle"]
        );
    }

    #[test]
    fn body_hash_ignores_layout_but_not_targets() {
        let base = 0x1_8000_0000;
        let first = hashed(
            base + 0x1000,
            (base + 0x5000, "Foo"),
            (base + 0x9000, "g_bar"),
        );
        // A later build: the function, its callee and the global all moved.
        let moved = hashed(
            base + 0x1400,
            (base + 0x6100, "Foo"),
            (base + 0xA080, "g_bar"),
        );
        assert_eq!(first, moved);
        // The same layout but a different callee is a different body.
        let retargeted = hashed(
            base + 0x1000,
            (base + 0x5000, "Other"),
            (base + 0x9000, "g_bar"),
        );
        assert_ne!(first, retargeted);
    }

    fn shape(at: u64, names: &BTreeMap<u64, String>, callee: u64, data: u64) -> Vec<u8> {
        let bytes = body(at, callee, data);
        decode_body(
            &bytes,
            64,
            at,
            false,
            0x1_8000_0000,
            &BTreeMap::new(),
            names,
            &BTreeMap::new(),
        )
        .shape
    }

    #[test]
    fn shape_hash_is_the_same_with_or_without_names() {
        let base = 0x1_8000_0000;
        let named = BTreeMap::from([
            (base + 0x5000, "Foo".to_string()),
            (base + 0x9000, "g_bar".to_string()),
        ]);
        let stripped = BTreeMap::from([(base + 0x5000, "sub_180005000".to_string())]);
        let with_pdb = shape(base + 0x1000, &named, base + 0x5000, base + 0x9000);
        // Another build, no PDB, everything moved.
        let without = shape(base + 0x1400, &stripped, base + 0x6100, base + 0xA080);
        assert_eq!(with_pdb, without);
        // A different instruction is still a different shape.
        let mut other = body(base + 0x1000, base + 0x5000, base + 0x9000);
        other[5] = 0x4C; // mov r8, [rip+...]
        let changed = decode_body(
            &other,
            64,
            base + 0x1000,
            false,
            base,
            &BTreeMap::new(),
            &named,
            &BTreeMap::new(),
        )
        .shape;
        assert_ne!(with_pdb, changed);
    }

    #[test]
    fn discovers_relative_calls_but_not_indirect_calls() {
        let image_base = 0x1_8000_0000;
        let start = image_base + 0x1000;
        // call 0x180001010; call rax; ret
        let bytes = [0xE8, 0x0B, 0x00, 0x00, 0x00, 0xFF, 0xD0, 0xC3];
        let targets = direct_call_target_rvas(&bytes, 64, start, image_base);
        assert_eq!(targets.into_iter().collect::<Vec<_>>(), vec![0x1010]);
    }

    #[test]
    fn inclusive_byte_loop_bound_proves_thirteen_bytes() {
        assert_eq!(
            count_from_cmp_branch("cmp qword ptr [rbp-8],0Ch", "jbe"),
            Some(13)
        );
        assert_eq!(count_from_cmp_branch("cmp rax,0Ch", "jb"), Some(12));
        assert_eq!(count_from_cmp_branch("cmp rax,0Ch", "jne"), None);
    }
}

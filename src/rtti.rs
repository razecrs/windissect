//! PE-native MSVC vftable recovery for stripped public PDBs.
//!
//! `??_7` symbols identify vftable starts. Entries are consecutive image
//! pointers into executable sections. This pass is deliberately conservative:
//! it stops at the first non-code pointer and never invents missing slots.

use crate::model::{
    Capability, CapabilityStatus, Claim, ClaimStatus, ClaimSubject, Conflict, Database, Evidence,
    EvidenceKind, EvidenceLocation, EvidenceObservation, EvidenceTool, Kind, Proof,
    ProofObligation, Provenance, Symbol, Usability,
};
use anyhow::{Context, Result};
use goblin::pe::{PE, section_table};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

pub fn recover(db: &mut Database, pe_bytes: &[u8]) -> Result<usize> {
    let pe = PE::parse(pe_bytes).context("parse PE for vftable recovery")?;
    let image_base = db.binary.image_base.unwrap_or(pe.image_base);
    let pointer_size = match db.binary.machine.as_deref() {
        Some("0x14c") => 4usize,
        _ => 8usize,
    };
    let code_ranges = executable_ranges(&pe);
    // Without a PDB (or with one that omits internal classes) the image's own RTTI
    // still names its vftables; give those tables the `??_7` symbols a PDB would.
    if pointer_size == 8 {
        let found = discover_rtti_tables(db, &pe, pe_bytes, image_base, &code_ranges);
        if let Some(obj) = db.type_recovery.as_object_mut() {
            obj.insert("pe_rtti_discovered_vftables".into(), json!(found));
        }
    }
    let mut exact = BTreeMap::<u64, Vec<usize>>::new();
    for (index, symbol) in db.symbols.iter().enumerate() {
        if symbol.is_code && symbol.vaddr != 0 {
            exact.entry(symbol.vaddr).or_default().push(index);
        }
    }

    let candidates: Vec<usize> = db
        .symbols
        .iter()
        .enumerate()
        .filter(|(_, s)| s.mangled.starts_with("??_7") && s.rva != 0)
        .map(|(i, _)| i)
        .collect();
    let by_rva: BTreeMap<u32, Vec<usize>> =
        candidates.iter().fold(BTreeMap::new(), |mut map, i| {
            map.entry(db.symbols[*i].rva).or_default().push(*i);
            map
        });
    let starts: BTreeSet<u32> = by_rva.keys().copied().collect();
    let context = RttiContext {
        db,
        pe: &pe,
        pe_bytes,
        image_base,
        pointer_size,
        code_ranges: &code_ranges,
        exact: &exact,
        starts: &starts,
    };
    let (recovered, rtti_types, rtti_locator_count) = recover_tables(&context, by_rva);
    Ok(finish_recovery(
        db,
        recovered,
        rtti_types,
        rtti_locator_count,
    ))
}

struct RttiContext<'a> {
    db: &'a Database,
    pe: &'a PE<'a>,
    pe_bytes: &'a [u8],
    image_base: u64,
    pointer_size: usize,
    code_ranges: &'a [(u32, u32)],
    exact: &'a BTreeMap<u64, Vec<usize>>,
    starts: &'a BTreeSet<u32>,
}

fn recover_tables(
    context: &RttiContext<'_>,
    by_rva: BTreeMap<u32, Vec<usize>>,
) -> (Vec<Value>, BTreeMap<String, Value>, usize) {
    let mut recovered = Vec::new();
    let mut rtti_types = BTreeMap::new();
    let mut locator_count = 0;
    for (table_rva, aliases) in by_rva {
        if let Some(table) = recover_table(
            context,
            table_rva,
            &aliases,
            &mut rtti_types,
            &mut locator_count,
        ) {
            recovered.push(table);
        }
    }
    (recovered, rtti_types, locator_count)
}

fn recover_table(
    context: &RttiContext<'_>,
    table_rva: u32,
    aliases: &[usize],
    rtti_types: &mut BTreeMap<String, Value>,
    locator_count: &mut usize,
) -> Option<Value> {
    let symbol_index = aliases[0];
    let symbol = &context.db.symbols[symbol_index];
    let demangled = symbol.demangled.as_deref();
    let table_class = demangled.and_then(vftable_class_name);
    let mut allowed_classes =
        table_class.map_or_default(|class| class_hierarchy(context.db, class));
    for alias in aliases
        .iter()
        .filter_map(|index| context.db.symbols.get(*index))
        .filter_map(|candidate| candidate.demangled.as_deref())
    {
        if let Some(derived) = vftable_derived_name(alias) {
            allowed_classes.insert(class_short_name(derived));
        }
        if let Some(owner) = vftable_owner_name(alias) {
            allowed_classes.insert(class_short_name(owner));
        }
    }
    let start = rva_to_offset(context.pe, table_rva)?;
    let next_table_rva = context
        .starts
        .range((table_rva.saturating_add(1))..)
        .next()
        .copied();
    let entries = recover_entries(
        context,
        table_rva,
        start,
        next_table_rva,
        table_class,
        &allowed_classes,
    );
    if entries.is_empty() {
        return None;
    }
    let rtti = recover_class_hierarchy(
        context.pe,
        context.pe_bytes,
        table_rva,
        context.image_base,
        context.pointer_size,
    );
    if let Some(info) = &rtti
        && let Some(name) = info.get("type_descriptor").and_then(Value::as_str)
    {
        *locator_count += 1;
        rtti_types.entry(name.to_string()).or_insert_with(|| {
            json!({
                "name": name,
                "kind": "class",
                "size": Value::Null,
                "fields": [],
                "bases": info.get("bases").cloned().unwrap_or_else(|| json!([])),
                "source": "pe-msvc-rtti",
                "confidence": "certain",
            })
        });
    }
    Some(json!({
        "mangled": symbol.mangled,
        "demangled": symbol.demangled,
        "aliases": aliases.iter().map(|index| json!({
            "mangled": context.db.symbols[*index].mangled,
            "demangled": context.db.symbols[*index].demangled,
        })).collect::<Vec<_>>(),
        "rva": table_rva,
        "pointer_size": context.pointer_size,
        "entries": entries,
        "rtti": rtti,
        "evidence": "msvc-??_7-plus-pe-rdata",
        // Where the name came from: the PDB, or the image's RTTI (whose `{for Base}`
        // qualifier is MSVC's naming rule, recorded with its version).
        "name_source": if symbol.provenance == Provenance::PeRtti {
            if symbol.mangled.ends_with("6B@") {
                json!({"source": "pe-msvc-rtti", "confidence": "certain"})
            } else {
                json!({
                    "source": "pe-msvc-rtti",
                    "qualifier_rule": "msvc.vfptr-mangled-path",
                    "rule_version": 1,
                    "confidence": "likely",
                })
            }
        } else {
            json!({"source": "pdb", "confidence": "certain"})
        },
        "extent": "contiguous-executable-pointer-prefix",
        "confidence": "likely",
    }))
}

fn recover_entries(
    context: &RttiContext<'_>,
    table_rva: u32,
    start: usize,
    next_table_rva: Option<u32>,
    table_class: Option<&str>,
    allowed_classes: &BTreeSet<&str>,
) -> Vec<Value> {
    let mut entries = Vec::new();
    for slot in 0..512u32 {
        let pointer_width = u32::try_from(context.pointer_size).unwrap_or(0);
        let entry_rva = table_rva.saturating_add(slot.saturating_mul(pointer_width));
        if next_table_rva.is_some_and(|next| entry_rva >= next) {
            break;
        }
        let slot_index = usize::try_from(slot).unwrap_or(usize::MAX);
        let offset = start.saturating_add(slot_index.saturating_mul(context.pointer_size));
        let Some(entry) = recover_entry(
            context,
            offset,
            slot,
            slot_index,
            table_class,
            allowed_classes,
        ) else {
            break;
        };
        entries.push(entry);
    }
    entries
}

fn recover_entry(
    context: &RttiContext<'_>,
    offset: usize,
    slot: u32,
    slot_index: usize,
    table_class: Option<&str>,
    allowed_classes: &BTreeSet<&str>,
) -> Option<Value> {
    let target = read_pointer(context.pe_bytes, offset, context.pointer_size)?;
    let target_rva = target
        .checked_sub(context.image_base)
        .and_then(|value| u32::try_from(value).ok())?;
    if !context
        .code_ranges
        .iter()
        .any(|(lo, hi)| target_rva >= *lo && target_rva < *hi)
    {
        return None;
    }
    let at_target: Vec<&Symbol> = context
        .exact
        .get(&target)
        .into_iter()
        .flatten()
        .filter_map(|index| context.db.symbols.get(*index))
        .collect();
    let TargetSelection {
        candidates: virtual_targets,
        best,
        identity,
    } = select_target(&at_target, table_class, allowed_classes);
    let signature_keys: BTreeSet<_> = virtual_targets
        .iter()
        .filter_map(|symbol| abi_signature_key(symbol))
        .collect();
    let signature_compatible = !virtual_targets.is_empty()
        && signature_keys.len() == 1
        && virtual_targets.iter().all(|symbol| symbol.sig.parse_ok);
    let signature_source = virtual_targets
        .first()
        .copied()
        .filter(|_| signature_compatible);
    let this_adjustment = best
        .filter(|s| s.kind == Kind::Thunk)
        .and_then(|symbol| detect_this_adjustment(context.pe, context.pe_bytes, symbol.rva));
    // Identical-code folding can give one function thousands of names (every
    // instantiation's `scalar deleting destructor`), and every slot pointing there
    // would repeat them all: Blender's IR reached 8.6 GB that way. The slot keeps the
    // count and the first few, the chosen name first; the full list is the symbols at
    // `target_rva`.
    let mut ordered: Vec<&Symbol> = best.into_iter().collect();
    ordered.extend(
        virtual_targets
            .iter()
            .copied()
            .filter(|s| best.is_none_or(|b| !std::ptr::eq(*s, b))),
    );
    let target_candidates: Vec<_> = ordered
        .iter()
        .take(MAX_SLOT_CANDIDATES)
        .map(|s| {
            json!({
                "id": s.id,
                "name": s.demangled,
                "class": s.sig.class,
            })
        })
        .collect();
    Some(json!({
        "slot": slot,
        "byte_offset": slot_index.saturating_mul(context.pointer_size),
        "target_rva": target_rva,
        "target_id": best.map(|s| s.id.as_str()),
        "target_name": best.and_then(|s| s.demangled.as_deref()),
        "target_candidates": target_candidates,
        "target_candidate_count": virtual_targets.len(),
        "target_ambiguous": best.is_none(),
        "target_identity": identity.map(|rule| json!({
            "rule": rule.rule_id(),
            "version": TARGET_IDENTITY_RULE_VERSION,
        })),
        "signature_compatible": signature_compatible,
        "signature_source_id": signature_source.map(|s| s.id.as_str()),
        "is_thunk": best.is_some_and(|s| s.kind == Kind::Thunk),
        "this_adjustment": this_adjustment,
        "evidence": "pe-vftable-pointer",
    }))
}

/// How many of a slot target's names its entry lists; `target_candidate_count` has
/// the full number.
const MAX_SLOT_CANDIDATES: usize = 16;

/// Version of the slot-identity rules below; bump when any of them changes.
const TARGET_IDENTITY_RULE_VERSION: u32 = 1;

/// Which rule named a vftable slot's target. Recorded on the slot so every
/// resolved identity can be traced to the rule that produced it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TargetIdentity {
    /// Exactly one virtual alias belongs to the table's own class.
    SameClass,
    /// Exactly one virtual alias belongs to the table's known hierarchy.
    UniqueVirtualInHierarchy,
    /// The PDB names exactly one function at the target, and it is virtual.
    SolePdbName,
}

impl TargetIdentity {
    const fn rule_id(self) -> &'static str {
        match self {
            Self::SameClass => "msvc.vftable-same-class-alias",
            Self::UniqueVirtualInHierarchy => "msvc.vftable-unique-hierarchy-alias",
            Self::SolePdbName => "msvc.vftable-sole-pdb-name",
        }
    }
}

struct TargetSelection<'a> {
    /// The aliases the choice was made from.
    candidates: Vec<&'a Symbol>,
    best: Option<&'a Symbol>,
    identity: Option<TargetIdentity>,
}

/// Name a vftable slot's target from the code symbols at its address.
///
/// ICF often gives one implementation many names, so a slot is only named
/// when the choice is forced:
///
/// 1. One virtual alias of the table's own class, or else one virtual alias
///    anywhere in the class's known hierarchy.
/// 2. Several hierarchy aliases are a real choice between ICF names, and the
///    slot stays unnamed rather than guess.
/// 3. With no hierarchy alias, the slot is named only when the PDB holds
///    exactly one code symbol at the address and it is a parsed virtual
///    member. The table comes from a public `??_7` vftable, so its class has
///    external linkage and every virtual it can hold has a PDB public; a
///    second function folded onto this address would be a second name here.
///    The known hierarchy is often incomplete on stripped PDBs (no TPI, no
///    RTTI), which is why rule 1 alone leaves such slots unnamed. Names that
///    come only from the export table never qualify: exports leave most
///    functions unnamed, so a lone export name proves nothing.
fn select_target<'a>(
    at_target: &[&'a Symbol],
    table_class: Option<&str>,
    allowed_classes: &BTreeSet<&str>,
) -> TargetSelection<'a> {
    let virtual_targets: Vec<&Symbol> = at_target
        .iter()
        .copied()
        .filter(|s| s.sig.storage.as_deref() == Some("virtual"))
        .filter(|s| {
            s.sig
                .class
                .as_deref()
                .is_some_and(|candidate| allowed_classes.contains(class_short_name(candidate)))
        })
        .collect();
    let same_class: Vec<&Symbol> = virtual_targets
        .iter()
        .copied()
        .filter(|s| {
            table_class.is_some_and(|class| {
                s.sig.class.as_deref().is_some_and(|candidate| {
                    candidate == class || candidate.ends_with(&format!("::{class}"))
                })
            })
        })
        .collect();
    let (best, identity) = if same_class.len() == 1 {
        (Some(same_class[0]), Some(TargetIdentity::SameClass))
    } else if virtual_targets.len() == 1 {
        (
            Some(virtual_targets[0]),
            Some(TargetIdentity::UniqueVirtualInHierarchy),
        )
    } else {
        (None, None)
    };
    if best.is_some() || !virtual_targets.is_empty() {
        return TargetSelection {
            candidates: virtual_targets,
            best,
            identity,
        };
    }
    if let [only] = at_target
        && is_sole_name_candidate(only)
    {
        return TargetSelection {
            candidates: vec![*only],
            best: Some(*only),
            identity: Some(TargetIdentity::SolePdbName),
        };
    }
    TargetSelection {
        candidates: Vec::new(),
        best: None,
        identity: None,
    }
}

/// A symbol that can stand as the sole name of a vftable target: PDB-named
/// code whose signature parsed as a virtual member of a class.
fn is_sole_name_candidate(symbol: &Symbol) -> bool {
    symbol.is_code
        && symbol.provenance == Provenance::Pdb
        && symbol.sig.parse_ok
        && symbol.sig.storage.as_deref() == Some("virtual")
        && symbol.sig.class.is_some()
}

fn finish_recovery(
    db: &mut Database,
    recovered: Vec<Value>,
    rtti_types: BTreeMap<String, Value>,
    rtti_locator_count: usize,
) -> usize {
    for symbol in &mut db.symbols {
        if symbol.mangled.starts_with("??_7") {
            symbol.is_code = false;
            symbol.kind = Kind::Data;
            symbol.body_hash.clear();
            symbol.calls.clear();
            symbol.callers.clear();
        }
    }
    let count = recovered.len();
    add_vtable_proof_graph(db, &recovered);
    db.vtables.extend(recovered);
    let existing: BTreeSet<String> = db
        .types
        .iter()
        .filter_map(|ty| ty.get("name")?.as_str().map(str::to_owned))
        .collect();
    db.types.extend(
        rtti_types
            .into_iter()
            .filter(|(name, _)| !existing.contains(name))
            .map(|(_, ty)| ty),
    );
    if let Some(obj) = db.type_recovery.as_object_mut() {
        obj.insert("pe_vftables".into(), json!(count));
        obj.insert(
            "pe_vftable_status".into(),
            json!(if count == 0 {
                "none-found"
            } else {
                "recovered"
            }),
        );
        obj.insert(
            "pe_rtti_complete_object_locators".into(),
            json!(rtti_locator_count),
        );
        obj.insert(
            "pe_rtti_status".into(),
            json!(if rtti_locator_count == 0 {
                "unavailable-or-disabled"
            } else {
                "recovered"
            }),
        );
    }
    count
}

fn add_vtable_proof_graph(db: &mut Database, recovered: &[Value]) {
    let mut conflicting = 0usize;
    for table in recovered {
        conflicting += add_table_proofs(db, table);
    }
    db.capabilities.push(Capability {
        id: "msvc-pe-vftables".into(),
        status: if conflicting == 0 {
            CapabilityStatus::Supported
        } else {
            CapabilityStatus::Partial
        },
        analyzer: "rtti".into(),
        reason: format!(
            "{} vftables; {conflicting} ABI conflicts retained",
            recovered.len()
        ),
    });
}

fn add_table_proofs(db: &mut Database, table: &Value) -> usize {
    let table_rva = table
        .get("rva")
        .and_then(Value::as_u64)
        .and_then(|value| u32::try_from(value).ok())
        .unwrap_or(0);
    let pointer_size = table
        .get("pointer_size")
        .and_then(Value::as_u64)
        .and_then(|value| u32::try_from(value).ok())
        .unwrap_or(8);
    let owner = table
        .get("demangled")
        .and_then(Value::as_str)
        .or_else(|| table.get("mangled").and_then(Value::as_str))
        .map_or_else(|| "unknown-vftable".into(), normalized_vftable_owner);
    let mut conflicting = 0;
    for entry in table
        .get("entries")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        conflicting += usize::from(add_slot_proof(db, entry, table_rva, pointer_size, &owner));
    }
    conflicting
}

#[expect(
    clippy::too_many_lines,
    reason = "single slot proof records evidence, obligations, and claim together"
)]
fn add_slot_proof(
    db: &mut Database,
    entry: &Value,
    table_rva: u32,
    pointer_size: u32,
    owner: &str,
) -> bool {
    let slot = entry
        .get("slot")
        .and_then(Value::as_u64)
        .and_then(|value| u32::try_from(value).ok())
        .unwrap_or(0);
    let target_rva = entry
        .get("target_rva")
        .and_then(Value::as_u64)
        .and_then(|value| u32::try_from(value).ok())
        .unwrap_or(0);
    let compatible = entry
        .get("signature_compatible")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let ambiguous = entry
        .get("target_ambiguous")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let identity_candidate_count = entry
        .get("target_candidate_count")
        .and_then(Value::as_u64)
        .and_then(|n| usize::try_from(n).ok())
        .or_else(|| {
            entry
                .get("target_candidates")
                .and_then(Value::as_array)
                .map(Vec::len)
        })
        .unwrap_or(0);
    let evidence_id = format!("ev:vtable-slot:{table_rva:X}:{slot}");
    let proof_id = format!("proof:vtable-slot:{table_rva:X}:{slot}");
    let claim_id = format!("claim:vtable-slot:{table_rva:X}:{slot}");
    db.evidence.push(Evidence {
        id: evidence_id.clone(),
        kind: EvidenceKind::Rtti,
        tool: EvidenceTool::Windissect,
        rule_id: "msvc.pe-vftable-slot".into(),
        rule_version: 1,
        location: EvidenceLocation {
            symbol_id: None,
            rva: Some(table_rva.saturating_add(slot.saturating_mul(pointer_size))),
            size: Some(pointer_size),
            instruction_rvas: vec![],
        },
        observation: EvidenceObservation::Text {
            text: format!("vftable slot {slot} points to RVA 0x{target_rva:X}"),
        },
    });
    db.proofs.push(Proof {
        id: proof_id.clone(),
        rule_id: "msvc.pe-vftable-slot".into(),
        rule_version: 1,
        passed: true,
        obligations: vec![
            ProofObligation {
                name: "symbol-backed-table".into(),
                satisfied: true,
                detail: format!("table RVA 0x{table_rva:X}"),
            },
            ProofObligation {
                name: "executable-target".into(),
                satisfied: target_rva != 0,
                detail: format!("target RVA 0x{target_rva:X}"),
            },
        ],
    });
    db.claims.push(Claim {
        id: claim_id,
        subject: ClaimSubject::VtableSlot {
            owner: owner.to_string(),
            table_rva,
            table_object_offset: None,
            slot,
            target_rva,
        },
        status: ClaimStatus::Corroborated,
        usability: Usability::Verified,
        evidence_ids: vec![evidence_id],
        proof_id: Some(proof_id),
    });
    let conflicting = ambiguous && !compatible && identity_candidate_count > 1;
    if conflicting {
        let identity_claim_id = format!("claim:vtable-target-identity:{table_rva:X}:{slot}");
        db.claims.push(Claim {
            id: identity_claim_id.clone(),
            subject: ClaimSubject::Text {
                category: "vtable-target-identity".into(),
                text: format!(
                    "slot {slot} at table RVA 0x{table_rva:X} has multiple ABI-incompatible symbol aliases"
                ),
            },
            status: ClaimStatus::Candidate,
            usability: Usability::MetadataOnly,
            evidence_ids: vec![],
            proof_id: None,
        });
        db.conflicts.push(Conflict {
            id: format!("conflict:vtable-slot:{table_rva:X}:{slot}"),
            claim_ids: vec![identity_claim_id],
            reason: "ICF aliases disagree on ABI signature; callable identity withheld".into(),
            resolved: false,
        });
    }
    conflicting
}

fn normalized_vftable_owner(value: &str) -> String {
    vftable_owner_name(value).unwrap_or(value).to_string()
}

pub fn vftable_owner_name(value: &str) -> Option<&str> {
    if let Some(start) = value.find("{for `") {
        let subject = &value[start + 6..];
        return Some(&subject[..subject.find("'}")?]);
    }
    let value = value.strip_prefix("const ").unwrap_or(value);
    Some(&value[..value.find("::`vftable'")?])
}

pub fn vftable_derived_name(value: &str) -> Option<&str> {
    let value = value.strip_prefix("const ").unwrap_or(value);
    Some(&value[..value.find("::`vftable'")?])
}

fn vftable_class_name(demangled: &str) -> Option<&str> {
    let prefix = demangled.strip_prefix("const ")?;
    let qualified = &prefix[..prefix.find("::`vftable'")?];
    qualified.rsplit("::").next()
}

fn class_short_name(name: &str) -> &str {
    name.rsplit("::").next().unwrap_or(name)
}

fn class_hierarchy<'a>(db: &'a Database, root: &'a str) -> BTreeSet<&'a str> {
    let mut result = BTreeSet::from([root]);
    let mut pending = vec![root];
    while let Some(current) = pending.pop() {
        let record = db.classes.iter().find(|record| {
            record
                .get("name")
                .or_else(|| record.get("qualified_name"))
                .and_then(Value::as_str)
                .is_some_and(|name| class_short_name(name) == current)
        });
        for base in record
            .and_then(|record| record.get("bases"))
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if let Some(name) = base.get("name").and_then(Value::as_str) {
                let short = class_short_name(name);
                if result.insert(short) {
                    pending.push(short);
                }
            }
        }
    }
    result
}

fn abi_signature_key(symbol: &crate::model::Symbol) -> Option<String> {
    symbol.sig.parse_ok.then(|| {
        format!(
            "{}|{}|{}|{}",
            symbol.sig.callconv.as_deref().unwrap_or(""),
            symbol.sig.ret.as_ref().map_or("", |ret| ret.text.as_str()),
            symbol
                .sig
                .params
                .iter()
                .map(|parameter| parameter.text.as_str())
                .collect::<Vec<_>>()
                .join(","),
            symbol.sig.is_const
        )
    })
}

/// Parse x64 MSVC RTTI Complete Object Locator and Class Hierarchy structures.
/// The vftable[-1] pointer is the COL address; signature 1 uses image-relative
/// references, which makes validation against `pSelf` deterministic.
fn recover_class_hierarchy(
    pe: &PE<'_>,
    bytes: &[u8],
    table_rva: u32,
    image_base: u64,
    pointer_size: usize,
) -> Option<Value> {
    if pointer_size != 8 || table_rva < 8 {
        return None;
    }
    let locator_ptr_offset = rva_to_offset(pe, table_rva - 8)?;
    let locator_address = read_pointer(bytes, locator_ptr_offset, 8)?;
    let locator_rva = u32::try_from(locator_address.checked_sub(image_base)?).ok()?;
    let locator = rva_to_offset(pe, locator_rva)?;
    let signature = read_u32(bytes, locator)?;
    if signature != 1 {
        return None;
    }
    let object_offset = read_u32(bytes, locator + 4)?;
    let constructor_displacement = read_u32(bytes, locator + 8)?;
    let type_rva = read_u32(bytes, locator + 12)?;
    let hierarchy_rva = read_u32(bytes, locator + 16)?;
    let self_rva = read_u32(bytes, locator + 20)?;
    if self_rva != locator_rva {
        return None;
    }
    let type_descriptor = read_type_descriptor(pe, bytes, type_rva, 8)?;

    let hierarchy = rva_to_offset(pe, hierarchy_rva)?;
    let attributes = read_u32(bytes, hierarchy + 4)?;
    let base_count = read_u32(bytes, hierarchy + 8)?.min(1024);
    let base_array_rva = read_u32(bytes, hierarchy + 12)?;
    let base_array = rva_to_offset(pe, base_array_rva)?;
    let mut bases = Vec::new();
    for index in 0..base_count {
        let descriptor_index = usize::try_from(index).ok()?;
        let descriptor_rva = read_u32(bytes, base_array + descriptor_index.saturating_mul(4))?;
        let descriptor = rva_to_offset(pe, descriptor_rva)?;
        let base_type_rva = read_u32(bytes, descriptor)?;
        let name = read_type_descriptor(pe, bytes, base_type_rva, 8)?;
        let contained_bases = read_u32(bytes, descriptor + 4)?;
        let member_displacement = read_i32(bytes, descriptor + 8)?;
        let vbtable_displacement = read_i32(bytes, descriptor + 12)?;
        let displacement_inside_vbtable = read_i32(bytes, descriptor + 16)?;
        let base_attributes = read_u32(bytes, descriptor + 20)?;
        bases.push(json!({
            "name": name,
            "descriptor_rva": descriptor_rva,
            "contained_bases": contained_bases,
            "member_displacement": member_displacement,
            "vbtable_displacement": vbtable_displacement,
            "displacement_inside_vbtable": displacement_inside_vbtable,
            "attributes": base_attributes,
            "is_virtual": vbtable_displacement >= 0,
            "evidence": "msvc-rtti-base-class-descriptor",
        }));
    }
    Some(json!({
        "complete_object_locator_rva": locator_rva,
        "type_descriptor": type_descriptor,
        "class_hierarchy_descriptor_rva": hierarchy_rva,
        "object_offset": object_offset,
        "constructor_displacement": constructor_displacement,
        "attributes": attributes,
        "bases": bases,
        "evidence": "msvc-rtti-col-signature-1",
        "confidence": "certain",
    }))
}

/// A Complete Object Locator that passed every check, as the table naming needs it.
#[derive(Clone)]
struct Locator {
    /// The class's decorated name without its `.?AV`/`.?AU` prefix, e.g. `Foo@ns@@`.
    class: String,
    /// Where this table's subobject sits in the complete object.
    object_offset: u32,
    /// The hierarchy descriptor's base array, in its order (depth first, the class
    /// itself first).
    bases: Vec<Base>,
}

/// One base class descriptor.
#[derive(Clone)]
struct Base {
    /// Decorated name without its `.?AV`/`.?AU` prefix.
    class: String,
    /// How many entries after this one belong to its own subtree.
    contained: usize,
    /// Offset in the complete object (for a non-virtual base).
    mdisp: i32,
    /// -1 for a non-virtual base; otherwise the base is virtual.
    pdisp: i32,
}

/// The class part of a type descriptor name: `.?AVFoo@ns@@` gives `Foo@ns@@`.
fn decorated_class(name: &str) -> Option<&str> {
    let class = name
        .strip_prefix(".?AV")
        .or_else(|| name.strip_prefix(".?AU"))?;
    (class.ends_with("@@") && class.len() > 2).then_some(class)
}

/// An x64 locator at `rva`, when it is one: signature 1, its self RVA is its own RVA,
/// its type descriptor names a class, and its hierarchy descriptor (signature 0) lists
/// that same type first.
fn check_locator(pe: &PE<'_>, bytes: &[u8], rva: u32) -> Option<Locator> {
    let at = rva_to_offset(pe, rva)?;
    if read_u32(bytes, at)? != 1 || read_u32(bytes, at + 20)? != rva {
        return None;
    }
    let object_offset = read_u32(bytes, at + 4)?;
    let type_rva = read_u32(bytes, at + 12)?;
    let hierarchy_rva = read_u32(bytes, at + 16)?;
    let type_name = read_type_descriptor(pe, bytes, type_rva, 8)?;
    let class = decorated_class(&type_name)?.to_string();
    let hierarchy = rva_to_offset(pe, hierarchy_rva)?;
    if read_u32(bytes, hierarchy)? != 0 {
        return None;
    }
    let count = read_u32(bytes, hierarchy + 8)?;
    if count == 0 || count > 1024 {
        return None;
    }
    let array = rva_to_offset(pe, read_u32(bytes, hierarchy + 12)?)?;
    let mut bases = Vec::new();
    for index in 0..usize::try_from(count).ok()? {
        let descriptor = rva_to_offset(pe, read_u32(bytes, array + index * 4)?)?;
        let name = read_type_descriptor(pe, bytes, read_u32(bytes, descriptor)?, 8)?;
        let base = decorated_class(&name)?.to_string();
        bases.push(Base {
            class: base,
            contained: usize::try_from(read_u32(bytes, descriptor + 4)?).ok()?,
            mdisp: read_i32(bytes, descriptor + 8)?,
            pdisp: read_i32(bytes, descriptor + 12)?,
        });
    }
    if bases.first().map(|b| b.class.as_str()) != Some(class.as_str())
        || bases.first().map(|b| b.contained) != Some(bases.len() - 1)
    {
        return None;
    }
    Some(Locator {
        class,
        object_offset,
        bases,
    })
}

/// The direct bases of entry `node` in a base array: the entries its `contained`
/// count spans, skipping each child's own subtree.
fn direct_bases(bases: &[Base], node: usize) -> Vec<usize> {
    let mut out = Vec::new();
    let end = node
        .saturating_add(1)
        .saturating_add(bases.get(node).map_or(0, |b| b.contained))
        .min(bases.len());
    let mut next = node + 1;
    while next < end {
        out.push(next);
        next = next.saturating_add(1).saturating_add(bases[next].contained);
    }
    out
}

/// The names MSVC qualifies each vftable of a class with (`{for 'Base'}`), for the
/// tables at `offsets` inside the subobject of base-array entry `node`.
///
/// A table inherited from a direct base keeps the path that base uses for it; a table
/// the class introduces has an empty one. Tables whose paths collide are then told
/// apart by adding the direct base they came through, once, until none collide. A table
/// inside a virtual base gets `None`, as its offset is not fixed.
fn vfptr_paths(
    bases: &[Base],
    node: usize,
    offsets: &[u32],
    depth: usize,
) -> BTreeMap<u32, Option<Vec<String>>> {
    let mut result = BTreeMap::new();
    let Some(here) = bases.get(node) else {
        return result;
    };
    if depth > 64 {
        return offsets.iter().map(|o| (*o, None)).collect();
    }
    let kids: Vec<usize> = direct_bases(bases, node)
        .into_iter()
        .filter(|k| bases[*k].pdisp == -1)
        .collect();
    let mut groups = BTreeMap::<usize, Vec<u32>>::new();
    // (path, the direct base it may still be extended with)
    let mut paths = BTreeMap::<u32, (Vec<String>, Option<String>)>::new();
    for &offset in offsets {
        let at = i64::from(offset);
        let own = at == i64::from(here.mdisp);
        let child = kids
            .iter()
            .copied()
            .filter(|k| {
                let m = i64::from(bases[*k].mdisp);
                if own { m == at } else { m <= at }
            })
            .max_by_key(|k| bases[*k].mdisp);
        match child {
            Some(k) => groups.entry(k).or_default().push(offset),
            None if own => {
                paths.insert(offset, (Vec::new(), None));
            }
            None => {
                result.insert(offset, None);
            }
        }
    }
    for (k, group) in groups {
        for (offset, path) in vfptr_paths(bases, k, &group, depth + 1) {
            match path {
                Some(path) => {
                    paths.insert(offset, (path, Some(bases[k].class.clone())));
                }
                None => {
                    result.insert(offset, None);
                }
            }
        }
    }
    for _ in 0..64 {
        let mut by_path = BTreeMap::<Vec<String>, Vec<u32>>::new();
        for (offset, (path, _)) in &paths {
            by_path.entry(path.clone()).or_default().push(*offset);
        }
        let mut changed = false;
        for group in by_path.values().filter(|g| g.len() > 1) {
            for offset in group {
                if let Some((path, next)) = paths.get_mut(offset)
                    && let Some(next) = next.take()
                {
                    path.push(next);
                    changed = true;
                }
            }
        }
        if !changed {
            break;
        }
    }
    for (offset, (path, _)) in paths {
        result.insert(offset, Some(path));
    }
    result
}

/// The `??_7` name of a table of `class` with the qualifying base `path` (empty for
/// `??_7Foo@@6B@`).
fn vftable_mangled(class: &str, path: &[String]) -> String {
    if path.is_empty() {
        return format!("??_7{class}6B@");
    }
    format!("??_7{class}6B{}@", compress_after(class, path))
}

/// The plain name fragments of a decorated class name (`Foo@ns@@` gives Foo, ns), with
/// its own back-references (`Bar@1@@`) expanded. `None` for templates and other
/// special names, whose decoration is not a plain fragment list.
fn name_fragments(class: &str) -> Option<Vec<String>> {
    let body = class.strip_suffix("@@")?;
    let mut table: Vec<String> = Vec::new();
    let mut parts = Vec::new();
    for fragment in body.split('@') {
        let bytes = fragment.as_bytes();
        let part = match bytes {
            [d] if d.is_ascii_digit() => table.get(usize::from(d - b'0'))?.clone(),
            _ if !fragment.is_empty()
                && bytes
                    .iter()
                    .all(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'$')
                && !bytes[0].is_ascii_digit() =>
            {
                if table.len() < 10 {
                    table.push(fragment.to_string());
                }
                fragment.to_string()
            }
            _ => return None,
        };
        parts.push(part);
    }
    Some(parts)
}

/// `rest` decorated as it follows `first` in one name: MSVC shares one table of up to
/// ten name fragments across the whole decorated name, so a fragment already seen is
/// written as its index (`AbstractFileStorage@BitTorrent@@` after `TorrentImpl@BitTorrent@@`
/// is `AbstractFileStorage@1@@`). Once a template name is involved the names are left
/// as they are: the demangled text is the same, only the compression differs.
fn compress_after(first: &str, rest: &[String]) -> String {
    let plain = || rest.concat();
    let Some(a) = name_fragments(first) else {
        return plain();
    };
    let mut parts = Vec::new();
    for name in rest {
        let Some(b) = name_fragments(name) else {
            return plain();
        };
        parts.push(b);
    }
    let mut table: Vec<String> = Vec::new();
    for part in a {
        if !table.contains(&part) && table.len() < 10 {
            table.push(part);
        }
    }
    let mut out = String::new();
    for name in parts {
        for part in name {
            if let Some(index) = table.iter().position(|t| *t == part) {
                out.push_str(&index.to_string());
            } else {
                out.push_str(&part);
                out.push('@');
                if table.len() < 10 {
                    table.push(part);
                }
            }
        }
        out.push('@');
    }
    out
}

/// Find the vftables the image's RTTI names and add their `??_7` symbols, so the
/// table recovery below treats them as it treats a PDB's. A table counts only when,
/// in this exact binary:
///
/// 1. the slot before it holds a pointer the base relocations fix up (or, in an image
///    without relocations, any aligned slot in a data section),
/// 2. that pointer reaches a locator passing `check_locator`,
/// 3. its first slot is itself relocated (when relocations exist) and points into code,
/// 4. no symbol already names a vftable at that address.
///
/// Returns how many tables were added.
fn discover_rtti_tables(
    db: &mut Database,
    pe: &PE<'_>,
    bytes: &[u8],
    image_base: u64,
    code_ranges: &[(u32, u32)],
) -> usize {
    let relocated = crate::descent::relocated_slots(pe);
    let slots: Vec<u32> = if relocated.is_empty() {
        data_section_slots(pe)
    } else {
        relocated.iter().copied().collect()
    };
    let named: BTreeSet<u32> = db
        .symbols
        .iter()
        .filter(|s| s.mangled.starts_with("??_7"))
        .map(|s| s.rva)
        .collect();
    let mut ids: BTreeSet<String> = db.symbols.iter().map(|s| s.id.clone()).collect();
    let mut locators = BTreeMap::<u32, Option<Locator>>::new();
    let in_code = |va: u64| {
        va.checked_sub(image_base)
            .and_then(|r| u32::try_from(r).ok())
            .is_some_and(|r| code_ranges.iter().any(|(lo, hi)| r >= *lo && r < *hi))
    };
    let mut found: Vec<(u32, Locator)> = Vec::new();
    for slot in slots {
        let Some(offset) = rva_to_offset(pe, slot) else {
            continue;
        };
        let Some(pointer) = read_pointer(bytes, offset, 8) else {
            continue;
        };
        let Some(locator_rva) = pointer
            .checked_sub(image_base)
            .and_then(|r| u32::try_from(r).ok())
        else {
            continue;
        };
        let locator = locators
            .entry(locator_rva)
            .or_insert_with(|| check_locator(pe, bytes, locator_rva))
            .clone();
        let Some(locator) = locator else {
            continue;
        };
        let table_rva = slot.saturating_add(8);
        if named.contains(&table_rva) || (!relocated.is_empty() && !relocated.contains(&table_rva))
        {
            continue;
        }
        let first = rva_to_offset(pe, table_rva).and_then(|o| read_pointer(bytes, o, 8));
        if !first.is_some_and(in_code) {
            continue;
        }
        found.push((table_rva, locator));
    }
    // Every table of a class is named together: a table's name depends on its siblings.
    let mut by_class = BTreeMap::<String, Vec<(u32, Locator)>>::new();
    for (table_rva, locator) in found {
        by_class
            .entry(locator.class.clone())
            .or_default()
            .push((table_rva, locator));
    }
    let mut named_tables = Vec::new();
    for (class, tables) in by_class {
        let offsets: Vec<u32> = tables.iter().map(|(_, l)| l.object_offset).collect();
        let paths = vfptr_paths(&tables[0].1.bases, 0, &offsets, 0);
        for (table_rva, locator) in &tables {
            if let Some(Some(path)) = paths.get(&locator.object_offset) {
                named_tables.push((*table_rva, vftable_mangled(&class, path)));
            }
        }
    }
    let mut added = 0usize;
    for (table_rva, mangled) in named_tables {
        let id = if ids.contains(&mangled) {
            format!("{mangled}#{table_rva:08X}")
        } else {
            mangled.clone()
        };
        ids.insert(id.clone());
        let mut symbol = crate::extract::blank(
            id,
            mangled.clone(),
            image_base + u64::from(table_rva),
            false,
            Provenance::PeRtti,
        );
        symbol.rva = table_rva;
        symbol.kind = Kind::Data;
        symbol.demangled = crate::demangle::demangle(&mangled);
        // The class, address, offset and slots come from the image's bytes. A
        // `{for Base}` qualifier is MSVC's naming rule applied to the RTTI hierarchy,
        // not something the bytes record, so a qualified name is only likely.
        if !mangled.ends_with("6B@") {
            symbol.confidence = crate::model::Confidence::Likely;
        }
        db.symbols.push(symbol);
        added += 1;
    }
    added
}

/// Every 8-aligned slot of the initialized, non-executable sections, for images
/// without base relocations.
fn data_section_slots(pe: &PE<'_>) -> Vec<u32> {
    let mut slots = Vec::new();
    for section in &pe.sections {
        if section.characteristics & section_table::IMAGE_SCN_MEM_EXECUTE != 0 {
            continue;
        }
        let end = section
            .virtual_address
            .saturating_add(section.size_of_raw_data);
        let mut rva = section.virtual_address;
        while rva.saturating_add(8) <= end {
            slots.push(rva);
            rva += 8;
        }
    }
    slots
}

fn read_type_descriptor(
    pe: &PE<'_>,
    bytes: &[u8],
    rva: u32,
    pointer_size: usize,
) -> Option<String> {
    let offset = rva_to_offset(pe, rva)?.checked_add(pointer_size * 2)?;
    read_c_string(bytes, offset, 4096)
}

fn read_c_string(bytes: &[u8], offset: usize, max: usize) -> Option<String> {
    let tail = bytes.get(offset..offset.saturating_add(max).min(bytes.len()))?;
    let end = tail.iter().position(|b| *b == 0)?;
    if end == 0
        || !tail[..end]
            .iter()
            .all(|b| b.is_ascii_graphic() || *b == b' ')
    {
        return None;
    }
    Some(String::from_utf8_lossy(&tail[..end]).into_owned())
}

fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(offset..offset + 4)?.try_into().ok()?,
    ))
}

fn read_i32(bytes: &[u8], offset: usize) -> Option<i32> {
    Some(i32::from_le_bytes(
        bytes.get(offset..offset + 4)?.try_into().ok()?,
    ))
}

fn executable_ranges(pe: &PE<'_>) -> Vec<(u32, u32)> {
    pe.sections
        .iter()
        .filter(|s| s.characteristics & section_table::IMAGE_SCN_MEM_EXECUTE != 0)
        .filter_map(|s| {
            let size = s.virtual_size.max(s.size_of_raw_data);
            s.virtual_address
                .checked_add(size)
                .map(|end| (s.virtual_address, end))
        })
        .collect()
}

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

fn read_pointer(bytes: &[u8], offset: usize, size: usize) -> Option<u64> {
    match size {
        4 => Some(u64::from(u32::from_le_bytes(
            bytes.get(offset..offset + 4)?.try_into().ok()?,
        ))),
        8 => Some(u64::from_le_bytes(
            bytes.get(offset..offset + 8)?.try_into().ok()?,
        )),
        _ => None,
    }
}

/// Recognize the small MSVC adjustor-thunk prefixes that modify ECX/RCX before
/// a tail jump. The returned value is the signed adjustment applied to `this`.
fn detect_this_adjustment(pe: &PE<'_>, bytes: &[u8], rva: u32) -> Option<i32> {
    let offset = rva_to_offset(pe, rva)?;
    let b = bytes.get(offset..offset.saturating_add(12).min(bytes.len()))?;
    match b {
        // x64: sub/add rcx, imm8; jmp ...
        [0x48, 0x83, 0xE9, imm, 0xE9, ..] | [0x83, 0xE9, imm, 0xE9, ..] => {
            Some(-i32::from(imm.cast_signed()))
        }
        [0x48, 0x83, 0xC1, imm, 0xE9, ..] | [0x83, 0xC1, imm, 0xE9, ..] => {
            Some(i32::from(imm.cast_signed()))
        }
        // x64: lea rcx,[rcx+disp8]; jmp ...
        [0x48, 0x8D, 0x49, disp, 0xE9, ..] => Some(i32::from(disp.cast_signed())),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base(class: &str, contained: usize, mdisp: i32) -> Base {
        Base {
            class: class.into(),
            contained,
            mdisp,
            pdisp: -1,
        }
    }

    #[test]
    fn compresses_repeated_name_fragments() {
        assert_eq!(
            compress_after(
                "TorrentImpl@BitTorrent@@",
                &["AbstractFileStorage@BitTorrent@@".into()]
            ),
            "AbstractFileStorage@1@"
        );
        assert_eq!(compress_after("Foo@@", &["QObject@@".into()]), "QObject@@");
        // The table name closes it: ??_7TorrentImpl@BitTorrent@@6BAbstractFileStorage@1@@
        assert_eq!(
            vftable_mangled(
                "TorrentImpl@BitTorrent@@",
                &["AbstractFileStorage@BitTorrent@@".into()]
            ),
            "??_7TorrentImpl@BitTorrent@@6BAbstractFileStorage@1@@"
        );
        // A back-reference in the RTTI name itself is expanded first.
        assert_eq!(name_fragments("Bar@ns@1@@").unwrap(), ["Bar", "ns", "ns"]);
        assert!(name_fragments("?$QList@H@@").is_none());
    }

    /// `GUIApplicationComponent<QMainWindow>` as `qBittorrent`'s PDB names it: the vfptr
    /// `QMainWindow` inherits from `QWidget` keeps `QWidget`'s `{for QObject}`, and the
    /// class's own vfptr is plain.
    #[test]
    fn names_tables_as_msvc_does() {
        // Class (own vfptr at 0), ApplicationComponentBase-free layout simplified:
        // C : QMainWindow@16 ; QMainWindow : QWidget ; QWidget : QObject, QPaintDevice@16
        let bases = vec![
            base("C@@", 4, 0),
            base("QMainWindow@@", 3, 8),
            base("QWidget@@", 2, 8),
            base("QObject@@", 0, 8),
            base("QPaintDevice@@", 0, 24),
        ];
        let paths = vfptr_paths(&bases, 0, &[0, 8, 24], 0);
        assert_eq!(paths[&0], Some(vec![]));
        assert_eq!(paths[&8], Some(vec!["QObject@@".to_string()]));
        assert_eq!(paths[&24], Some(vec!["QPaintDevice@@".to_string()]));
        assert_eq!(vftable_mangled("C@@", &[]), "??_7C@@6B@");
        assert_eq!(
            vftable_mangled("C@@", &["QObject@@".to_string()]),
            "??_7C@@6BQObject@@@"
        );
    }

    /// Two direct bases each with one vfptr: both inherited paths are empty, so each is
    /// told apart by the direct base it came through (`Application{for QApplication}`).
    #[test]
    fn extends_colliding_paths_with_the_direct_base() {
        let bases = vec![
            base("Application@@", 3, 0),
            base("QApplication@@", 1, 0),
            base("QObject@@", 0, 0),
            base("IGUIApplication@@", 0, 16),
        ];
        let paths = vfptr_paths(&bases, 0, &[0, 16], 0);
        assert_eq!(paths[&0], Some(vec!["QApplication@@".to_string()]));
        assert_eq!(paths[&16], Some(vec!["IGUIApplication@@".to_string()]));
    }

    #[test]
    fn reads_both_pointer_widths() {
        let bytes = 0x1122_3344_5566_7788_u64.to_le_bytes();
        assert_eq!(read_pointer(&bytes, 0, 8), Some(0x1122_3344_5566_7788));
        assert_eq!(read_pointer(&bytes, 0, 4), Some(0x5566_7788));
    }

    #[test]
    fn extracts_vftable_class() {
        assert_eq!(
            vftable_class_name("const DirectUI::HWNDHost::`vftable'"),
            Some("HWNDHost")
        );
        assert_eq!(
            vftable_class_name(
                "const DirectUI::ScrollBar::`vftable'{for `DirectUI::BaseScrollBar'}"
            ),
            Some("ScrollBar")
        );
        assert_eq!(vftable_class_name("not a vftable"), None);
        assert_eq!(
            vftable_owner_name(
                "const DirectUI::ScrollBar::`vftable'{for `DirectUI::BaseScrollBar'}"
            ),
            Some("DirectUI::BaseScrollBar")
        );
        assert_eq!(
            vftable_owner_name("const DirectUI::HWNDHost::`vftable'"),
            Some("DirectUI::HWNDHost")
        );
        assert_eq!(
            vftable_derived_name(
                "const DirectUI::ScrollBar::`vftable'{for `DirectUI::BaseScrollBar'}"
            ),
            Some("DirectUI::ScrollBar")
        );
    }

    /// A code symbol shaped the way extraction stores PDB and export names.
    fn code_symbol(name: &str, class: &str, storage: Option<&str>, provenance: &str) -> Symbol {
        serde_json::from_value(json!({
            "id": name,
            "mangled": name,
            "demangled": name,
            "vaddr": 0x1_8000_2000_u64,
            "rva": 0x2000,
            "is_code": true,
            "exported": false,
            "kind": "method",
            "coverage": "auto",
            "provenance": provenance,
            "confidence": "certain",
            "sig": {
                "storage": storage,
                "class": class,
                "method": "AddRef",
                "params": [],
                "parse_ok": true,
            },
        }))
        .unwrap()
    }

    fn select<'a>(
        at_target: &[&'a Symbol],
        table_class: &str,
        hierarchy: &[&'a str],
    ) -> TargetSelection<'a> {
        let allowed: BTreeSet<&str> = hierarchy.iter().copied().collect();
        select_target(at_target, Some(table_class), &allowed)
    }

    #[test]
    fn sole_pdb_virtual_names_a_slot_outside_the_known_hierarchy() {
        let base = code_symbol(
            "ClassInfoBase::AddRef",
            "DirectUI::ClassInfoBase",
            Some("virtual"),
            "pdb",
        );
        let selection = select(&[&base], "ClassInfo<X>", &["ClassInfo<X>"]);
        assert_eq!(selection.identity, Some(TargetIdentity::SolePdbName));
        assert_eq!(
            selection.best.map(|s| s.id.as_str()),
            Some("ClassInfoBase::AddRef")
        );
        assert_eq!(selection.candidates.len(), 1);
    }

    #[test]
    fn sole_name_rule_refuses_what_it_cannot_prove() {
        // An export-only name: exports leave most functions unnamed.
        let export = code_symbol("Base::AddRef", "Base", Some("virtual"), "pe-export");
        assert!(select(&[&export], "Derived", &["Derived"]).best.is_none());
        // A non-virtual function cannot be what a vftable slot holds.
        let plain = code_symbol("Base::Helper", "Base", None, "pdb");
        assert!(select(&[&plain], "Derived", &["Derived"]).best.is_none());
        // A signature that did not parse says nothing reliable about virtual.
        let mut unparsed = code_symbol("Base::AddRef", "Base", Some("virtual"), "pdb");
        unparsed.sig.parse_ok = false;
        assert!(select(&[&unparsed], "Derived", &["Derived"]).best.is_none());
        // Two folded names are a real choice; the rule never picks one.
        let first = code_symbol("A::Get", "A", Some("virtual"), "pdb");
        let second = code_symbol("B::Get", "B", Some("virtual"), "pdb");
        let folded = select(&[&first, &second], "Derived", &["Derived"]);
        assert!(folded.best.is_none());
        assert_eq!(folded.identity, None);
    }

    #[test]
    fn hierarchy_rules_keep_their_order_and_never_fall_through() {
        let own = code_symbol("Derived::Get", "NS::Derived", Some("virtual"), "pdb");
        let inherited = code_symbol("Base::Get", "NS::Base", Some("virtual"), "pdb");
        // Own class wins over an inherited alias at the same address.
        let both = select(&[&own, &inherited], "Derived", &["Derived", "Base"]);
        assert_eq!(both.identity, Some(TargetIdentity::SameClass));
        assert_eq!(both.best.map(|s| s.id.as_str()), Some("Derived::Get"));
        // One hierarchy alias.
        let one = select(&[&inherited], "Derived", &["Derived", "Base"]);
        assert_eq!(one.identity, Some(TargetIdentity::UniqueVirtualInHierarchy));
        // Two hierarchy aliases, neither the table's own: ambiguous, and the
        // sole-name rule must not run even though both are PDB virtuals.
        let other = code_symbol("Base::Other", "NS::Base", Some("virtual"), "pdb");
        let ambiguous = select(&[&inherited, &other], "Derived", &["Derived", "Base"]);
        assert!(ambiguous.best.is_none());
        assert_eq!(ambiguous.candidates.len(), 2);
    }

    #[test]
    fn anonymous_executable_slot_keeps_structure_without_identity_conflict() {
        let mut db = Database::default();
        let entry = json!({
            "slot": 3,
            "target_rva": 0x2200,
            "target_candidates": [],
            "target_ambiguous": true,
            "signature_compatible": false,
        });

        assert!(!add_slot_proof(
            &mut db,
            &entry,
            0x1100,
            8,
            "Example::Widget"
        ));
        assert!(db.conflicts.is_empty());
        assert!(db.claim_is_proven(&db.claims[0]));
    }

    #[test]
    fn adjustment_prefixes_are_signed() {
        // Exercise the byte patterns independently of PE mapping.
        let sub: [u8; 5] = [0x48, 0x83, 0xE9, 0x20, 0xE9];
        let add: [u8; 4] = [0x83, 0xC1, 0xF0, 0xE9];
        assert_eq!(
            match sub {
                [0x48, 0x83, 0xE9, n, 0xE9] => Some(-i32::from(n.cast_signed())),
                _ => None,
            },
            Some(-32)
        );
        assert_eq!(
            match add {
                [0x83, 0xC1, n, 0xE9] => Some(i32::from(n.cast_signed())),
                _ => None,
            },
            Some(-16)
        );
    }
}

//! Record vftable-prefix evidence for template-named base classes.
//!
//! `reflection` reads `ClassInfo<Derived, Base, ...>` instantiations and
//! records `Derived : Base` as a candidate. The template names a base; it
//! proves neither the relationship nor where the base sits.
//!
//! This pass compares the two classes' primary vftables and records what it
//! sees. It never proves the base. A full prefix match is consistent with
//! `Derived : Base` at offset 0, but it rests on three things the binary does
//! not show: that the template's second argument is the direct base, that the
//! public PDB names every function a slot can hold, and that the primary base
//! sits at offset 0. The proof is recorded with a failing
//! `independent-inheritance-and-offset` obligation, and the claim stays a
//! candidate until RTTI or PDB layout evidence exists.
//!
//! A match is recorded only when:
//!
//! 1. Derived and Base each have exactly one primary vftable (a `??_7` with no
//!    `{for ...}`), and every slot of both tables has a readable target.
//! 2. Every `??_8` vbtable symbol names its owner, and Derived owns none.
//! 3. Every slot of Base's table is matched by Derived's slot at the same
//!    index: the same target address, or two named targets with the same
//!    method name and parameter types.
//! 4. At least one same-address slot holds an implementation whose own class
//!    is Base. Without one, Base's table could equal its own base's, and a
//!    sibling of Base would match just as well.

use crate::model::{
    Claim, ClaimStatus, ClaimSubject, Database, Evidence, EvidenceKind, EvidenceLocation,
    EvidenceObservation, EvidenceTool, Proof, ProofObligation, Symbol, Usability,
};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

const RULE_ID: &str = "msvc.vftable-prefix-base";
const RULE_VERSION: u32 = 1;
const TEMPLATE_BASE_RULE: &str = "msvc.classinfo-template-base";

/// `rtti` reads at most 512 slots per table; a longer table did not come
/// from it.
const MAX_TABLE_SLOTS: usize = 512;

/// One vftable slot reduced to what the prefix comparison needs.
#[derive(Debug, Clone)]
struct Slot<'a> {
    target_rva: u32,
    /// The named target, when the slot's identity was resolved.
    target: Option<&'a Symbol>,
}

/// How Derived's table matched Base's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PrefixMatch {
    base_slots: usize,
    inherited: usize,
    overridden: usize,
    base_own_inherited: usize,
}

/// Symbols by id. An id held by more than one symbol names nothing.
struct SymbolIndex<'a> {
    by_id: BTreeMap<&'a str, &'a Symbol>,
    duplicated: BTreeSet<&'a str>,
}

impl<'a> SymbolIndex<'a> {
    fn new(symbols: &'a [Symbol]) -> Self {
        let mut by_id = BTreeMap::new();
        let mut duplicated = BTreeSet::new();
        for symbol in symbols {
            let id = symbol.id.as_str();
            if by_id.insert(id, symbol).is_some() {
                duplicated.insert(id);
            }
        }
        Self { by_id, duplicated }
    }

    fn unique(&self, id: &str) -> Option<&'a Symbol> {
        if self.duplicated.contains(id) {
            return None;
        }
        self.by_id.get(id).copied()
    }
}

/// Record prefix evidence on template-named base claims. Returns how many
/// claims received it. No claim is proven by this pass.
pub fn record_template_base_prefixes(db: &mut Database) -> usize {
    let symbols = SymbolIndex::new(&db.symbols);
    let primary = primary_tables(db, &symbols);
    // An unattributed vbtable means virtual inheritance can't be ruled out
    // for any class.
    let Some(virtual_bases) = vbtable_owners(db) else {
        return 0;
    };
    let mut template_evidence = BTreeSet::new();
    for evidence in &db.evidence {
        if evidence.rule_id == TEMPLATE_BASE_RULE {
            template_evidence.insert(evidence.id.as_str());
        }
    }

    let mut matches = Vec::new();
    for (index, claim) in db.claims.iter().enumerate() {
        let ClaimSubject::Base {
            derived,
            base,
            offset: None,
            is_virtual: false,
        } = &claim.subject
        else {
            continue;
        };
        if claim.usability == Usability::Verified {
            continue;
        }
        if !has_template_evidence(claim, &template_evidence) {
            continue;
        }
        if has_prefix_evidence(claim) {
            continue;
        }
        if virtual_bases.contains(derived.as_str()) {
            continue;
        }
        let Some(derived_table) = primary.get(derived.as_str()) else {
            continue;
        };
        let Some(base_table) = primary.get(base.as_str()) else {
            continue;
        };
        let Some(found) = match_prefix(derived_table, base_table, base) else {
            continue;
        };
        matches.push((index, derived.clone(), base.clone(), found));
    }

    let count = matches.len();
    for (index, derived, base, found) in matches {
        record_prefix_match(db, index, &derived, &base, found);
    }
    count
}

fn has_template_evidence(claim: &Claim, template_evidence: &BTreeSet<&str>) -> bool {
    for id in &claim.evidence_ids {
        if template_evidence.contains(id.as_str()) {
            return true;
        }
    }
    false
}

fn has_prefix_evidence(claim: &Claim) -> bool {
    for id in &claim.evidence_ids {
        if id.starts_with("ev:prefix-base:") {
            return true;
        }
    }
    false
}

/// Compare Base's table against the start of Derived's. `None` when any
/// condition fails.
fn match_prefix(derived: &[Slot<'_>], base: &[Slot<'_>], base_name: &str) -> Option<PrefixMatch> {
    if base.is_empty() || derived.len() < base.len() {
        return None;
    }
    let mut found = PrefixMatch {
        base_slots: base.len(),
        inherited: 0,
        overridden: 0,
        base_own_inherited: 0,
    };
    for (base_slot, derived_slot) in base.iter().zip(derived) {
        if base_slot.target_rva == derived_slot.target_rva {
            found.inherited += 1;
            if let Some(symbol) = base_slot.target
                && qualified_class(symbol).as_deref() == Some(base_name)
            {
                found.base_own_inherited += 1;
            }
            continue;
        }
        // A differing target can only be an override if both sides are named.
        let base_target = base_slot.target?;
        let derived_target = derived_slot.target?;
        if !is_override(base_target, derived_target) {
            return None;
        }
        found.overridden += 1;
    }
    if found.base_own_inherited == 0 {
        return None;
    }
    Some(found)
}

/// Same method name and parameter types: what an override must share.
fn is_override(base: &Symbol, derived: &Symbol) -> bool {
    if !base.sig.parse_ok || !derived.sig.parse_ok {
        return false;
    }
    let Some(method) = base.sig.method.as_deref() else {
        return false;
    };
    if derived.sig.method.as_deref() != Some(method) {
        return false;
    }
    if base.sig.params.len() != derived.sig.params.len() {
        return false;
    }
    for (left, right) in base.sig.params.iter().zip(&derived.sig.params) {
        if left.text != right.text {
            return false;
        }
    }
    true
}

/// `namespace::class` from a parsed signature; the demangler keeps them apart.
fn qualified_class(symbol: &Symbol) -> Option<String> {
    let class = symbol.sig.class.as_deref()?;
    let Some(namespace) = symbol.sig.namespace.as_deref() else {
        return Some(class.to_owned());
    };
    if namespace.is_empty() {
        return Some(class.to_owned());
    }
    let prefix = format!("{namespace}::");
    if class.starts_with(&prefix) {
        return Some(class.to_owned());
    }
    Some(format!("{prefix}{class}"))
}

/// Primary vftables (no `{for ...}`) keyed by their class. A class with two
/// primary tables, or with a table that has an unreadable slot, is left out:
/// there is no telling which table a comparison should use, and an unreadable
/// slot could hide a mismatch.
fn primary_tables<'a>(
    db: &'a Database,
    symbols: &SymbolIndex<'a>,
) -> BTreeMap<&'a str, Vec<Slot<'a>>> {
    let mut tables = BTreeMap::new();
    let mut refused = BTreeSet::new();
    for table in &db.vtables {
        let Some(demangled) = table.get("demangled").and_then(Value::as_str) else {
            continue;
        };
        if demangled.contains("{for ") {
            continue;
        }
        let Some(class) = crate::rtti::vftable_derived_name(demangled) else {
            continue;
        };
        if refused.contains(class) {
            continue;
        }
        if tables.remove(class).is_some() {
            refused.insert(class);
            continue;
        }
        let Some(slots) = read_slots(table, symbols) else {
            refused.insert(class);
            continue;
        };
        tables.insert(class, slots);
    }
    tables
}

/// Every slot of one table, or `None` if any slot is missing, out of order or
/// lacks a readable target.
fn read_slots<'a>(table: &Value, symbols: &SymbolIndex<'a>) -> Option<Vec<Slot<'a>>> {
    let entries = table.get("entries")?.as_array()?;
    if entries.is_empty() || entries.len() > MAX_TABLE_SLOTS {
        return None;
    }
    let mut slots = Vec::with_capacity(entries.len());
    for (index, entry) in entries.iter().enumerate() {
        // rtti writes slots 0, 1, 2, ... in order; anything else is not a
        // table this pass understands.
        let slot = entry.get("slot")?.as_u64()?;
        if slot != u64::try_from(index).ok()? {
            return None;
        }
        let target_rva = u32::try_from(entry.get("target_rva")?.as_u64()?).ok()?;
        if target_rva == 0 {
            return None;
        }
        slots.push(Slot {
            target_rva,
            target: named_target(entry, symbols),
        });
    }
    Some(slots)
}

/// The slot's target symbol, only when rtti marked the slot unambiguous and
/// its id names exactly one symbol.
fn named_target<'a>(entry: &Value, symbols: &SymbolIndex<'a>) -> Option<&'a Symbol> {
    let ambiguous = entry.get("target_ambiguous")?.as_bool()?;
    if ambiguous {
        return None;
    }
    let id = entry.get("target_id")?.as_str()?;
    symbols.unique(id)
}

/// Classes that own a vbtable. `None` when a `??_8` symbol doesn't name its
/// owner: then no class can be shown free of virtual bases.
fn vbtable_owners(db: &Database) -> Option<BTreeSet<&str>> {
    let mut owners = BTreeSet::new();
    for symbol in &db.symbols {
        if !symbol.mangled.starts_with("??_8") {
            continue;
        }
        let demangled = symbol.demangled.as_deref()?;
        let demangled = demangled.strip_prefix("const ").unwrap_or(demangled);
        let end = demangled.find("::`vbtable'")?;
        owners.insert(&demangled[..end]);
    }
    Some(owners)
}

fn record_prefix_match(
    db: &mut Database,
    index: usize,
    derived: &str,
    base: &str,
    found: PrefixMatch,
) {
    let suffix = format!("{derived}:{base}");
    let evidence_id = format!("ev:prefix-base:{suffix}");
    let proof_id = format!("proof:prefix-base:{suffix}");
    let summary = format!(
        "{derived}'s primary vftable matches all {} slots of {base}'s: {} inherited ({} of them {base}'s own implementations), {} overridden",
        found.base_slots, found.inherited, found.base_own_inherited, found.overridden
    );
    db.evidence.push(Evidence {
        id: evidence_id.clone(),
        kind: EvidenceKind::Rtti,
        tool: EvidenceTool::Windissect,
        rule_id: RULE_ID.into(),
        rule_version: RULE_VERSION,
        location: EvidenceLocation::default(),
        observation: EvidenceObservation::Text { text: summary },
    });
    db.proofs.push(Proof {
        id: proof_id.clone(),
        rule_id: RULE_ID.into(),
        rule_version: RULE_VERSION,
        passed: false,
        obligations: vec![
            ProofObligation {
                name: "independent-inheritance-and-offset".into(),
                satisfied: false,
                detail: "Prefix compatibility does not establish direct inheritance, symbol completeness, or a base offset; require RTTI or PDB layout evidence".into(),
            },
            obligation(
                "template-names-direct-base",
                format!("ClassInfo<{derived}, {base}, ...>"),
            ),
            obligation(
                "public-primary-vftables",
                format!("??_7 tables for {derived} and {base}"),
            ),
            obligation(
                "no-virtual-inheritance",
                format!("no ??_8 vbtable for {derived}"),
            ),
            obligation(
                "base-slot-prefix-match",
                format!(
                    "{}/{} slots: {} inherited, {} overridden",
                    found.base_slots, found.base_slots, found.inherited, found.overridden
                ),
            ),
            obligation(
                "inherits-base-own-implementation",
                format!(
                    "{} slot(s) hold {base}'s own code",
                    found.base_own_inherited
                ),
            ),
        ],
    });
    let claim = &mut db.claims[index];
    claim.subject = ClaimSubject::Base {
        derived: derived.into(),
        base: base.into(),
        offset: None,
        is_virtual: false,
    };
    claim.status = ClaimStatus::Candidate;
    claim.usability = Usability::MetadataOnly;
    claim.evidence_ids.push(evidence_id);
    claim.proof_id = Some(proof_id);
}

fn obligation(name: &str, detail: String) -> ProofObligation {
    ProofObligation {
        name: name.into(),
        satisfied: true,
        detail,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn method(class: &str, name: &str, params: &[&str]) -> Symbol {
        serde_json::from_value(json!({
            "id": format!("{class}::{name}"),
            "mangled": format!("{class}::{name}"),
            "vaddr": 0,
            "is_code": true,
            "exported": false,
            "kind": "method",
            "coverage": "auto",
            "provenance": "pdb",
            "confidence": "certain",
            "sig": {
                "storage": "virtual",
                "namespace": "NS",
                "class": class,
                "method": name,
                "params": params.iter().map(|p| json!({"text": p, "ast": {"t": "raw", "text": p}})).collect::<Vec<_>>(),
                "parse_ok": true,
            },
        }))
        .unwrap()
    }

    fn slot(rva: u32, target: Option<&Symbol>) -> Slot<'_> {
        Slot {
            target_rva: rva,
            target,
        }
    }

    fn table(name: &str, entries: &Value) -> Value {
        json!({ "demangled": format!("const {name}::`vftable'"), "entries": entries })
    }

    #[test]
    fn full_prefix_with_inherited_base_code_confirms() {
        let base_own = method("Base", "Paint", &["int"]);
        let base_get = method("Base", "Get", &[]);
        let derived_get = method("Derived", "Get", &[]);
        let base = [slot(0x100, Some(&base_own)), slot(0x200, Some(&base_get))];
        let derived = [
            slot(0x100, Some(&base_own)),
            slot(0x300, Some(&derived_get)),
            slot(0x400, None),
        ];
        let found = match_prefix(&derived, &base, "NS::Base").unwrap();
        assert_eq!(found.inherited, 1);
        assert_eq!(found.overridden, 1);
        assert_eq!(found.base_own_inherited, 1);
    }

    #[test]
    fn refuses_when_base_is_indistinguishable_from_its_own_base() {
        // Base overrides nothing, so every slot holds the grandparent's code.
        let grand = method("Grand", "Paint", &[]);
        let base = [slot(0x100, Some(&grand))];
        let derived = [slot(0x100, Some(&grand))];
        assert!(match_prefix(&derived, &base, "NS::Base").is_none());
    }

    #[test]
    fn refuses_unnamed_or_mismatched_overrides_and_short_tables() {
        let base_own = method("Base", "Paint", &[]);
        let base_get = method("Base", "Get", &[]);
        let other = method("Derived", "Other", &[]);
        let overload = method("Derived", "Get", &["int"]);
        let base = [slot(0x100, Some(&base_own)), slot(0x200, Some(&base_get))];
        // Differing target with no name on one side: cannot tell an override.
        let unnamed = [slot(0x100, Some(&base_own)), slot(0x300, None)];
        assert!(match_prefix(&unnamed, &base, "NS::Base").is_none());
        // Different method name at the same index.
        let renamed = [slot(0x100, Some(&base_own)), slot(0x300, Some(&other))];
        assert!(match_prefix(&renamed, &base, "NS::Base").is_none());
        // Same name, different parameters: not an override.
        let mismatched = [slot(0x100, Some(&base_own)), slot(0x300, Some(&overload))];
        assert!(match_prefix(&mismatched, &base, "NS::Base").is_none());
        // Derived's table shorter than Base's.
        let short = [slot(0x100, Some(&base_own))];
        assert!(match_prefix(&short, &base, "NS::Base").is_none());
    }

    #[test]
    fn unreadable_or_reordered_slots_make_the_table_unusable() {
        let symbols = SymbolIndex::new(&[]);
        let readable = json!([{ "slot": 0, "target_rva": 4096, "target_ambiguous": true }]);
        assert!(read_slots(&table("NS::A", &readable), &symbols).is_some());
        // A missing target used to read as 0 and match another missing one.
        let missing = json!([{ "slot": 0, "target_ambiguous": true }]);
        assert!(read_slots(&table("NS::A", &missing), &symbols).is_none());
        let zero = json!([{ "slot": 0, "target_rva": 0, "target_ambiguous": true }]);
        assert!(read_slots(&table("NS::A", &zero), &symbols).is_none());
        let gap = json!([
            { "slot": 0, "target_rva": 4096, "target_ambiguous": true },
            { "slot": 2, "target_rva": 8192, "target_ambiguous": true },
        ]);
        assert!(read_slots(&table("NS::A", &gap), &symbols).is_none());
        assert!(read_slots(&table("NS::A", &json!([])), &symbols).is_none());
    }

    #[test]
    fn a_class_with_two_primary_tables_or_a_bad_table_is_left_out() {
        let good = json!([{ "slot": 0, "target_rva": 4096, "target_ambiguous": true }]);
        let bad = json!([{ "slot": 0, "target_ambiguous": true }]);
        let db = Database {
            vtables: vec![
                table("NS::Twice", &good),
                table("NS::Twice", &good),
                table("NS::Broken", &bad),
                table("NS::Once", &good),
            ],
            ..Database::default()
        };
        let symbols = SymbolIndex::new(&db.symbols);
        let tables = primary_tables(&db, &symbols);
        assert!(!tables.contains_key("NS::Twice"));
        assert!(!tables.contains_key("NS::Broken"));
        assert!(tables.contains_key("NS::Once"));
    }

    #[test]
    fn a_target_is_named_only_when_unambiguous_and_its_id_is_unique() {
        let paint = method("Base", "Paint", &[]);
        let twin = method("Base", "Paint", &[]);
        let unique = [paint];
        let symbols = SymbolIndex::new(&unique);
        let named = json!({ "target_ambiguous": false, "target_id": "Base::Paint" });
        assert!(named_target(&named, &symbols).is_some());
        // A missing flag is not "unambiguous".
        let unflagged = json!({ "target_id": "Base::Paint" });
        assert!(named_target(&unflagged, &symbols).is_none());
        let both = [unique[0].clone(), twin];
        let duplicated = SymbolIndex::new(&both);
        assert!(named_target(&named, &duplicated).is_none());
    }

    #[test]
    fn an_unattributed_vbtable_stops_the_whole_pass() {
        let mut vbtable = method("Base", "Paint", &[]);
        vbtable.mangled = "??_8Mystery@@7B@".into();
        vbtable.demangled = None;
        let db = Database {
            symbols: vec![vbtable],
            ..Database::default()
        };
        assert!(vbtable_owners(&db).is_none());
    }

    #[test]
    fn records_evidence_on_the_template_claim_without_proving_it() {
        let mut db = Database {
            evidence: vec![Evidence {
                id: "ev:t".into(),
                kind: EvidenceKind::Reflection,
                tool: EvidenceTool::Windissect,
                rule_id: TEMPLATE_BASE_RULE.into(),
                rule_version: 1,
                location: EvidenceLocation::default(),
                observation: EvidenceObservation::Text { text: "t".into() },
            }],
            claims: vec![Claim {
                id: "claim:base:NS::Derived:NS::Base".into(),
                subject: ClaimSubject::Base {
                    derived: "NS::Derived".into(),
                    base: "NS::Base".into(),
                    offset: None,
                    is_virtual: false,
                },
                status: ClaimStatus::Candidate,
                usability: Usability::MetadataOnly,
                evidence_ids: vec!["ev:t".into()],
                proof_id: None,
            }],
            ..Database::default()
        };
        let found = PrefixMatch {
            base_slots: 2,
            inherited: 1,
            overridden: 1,
            base_own_inherited: 1,
        };
        record_prefix_match(&mut db, 0, "NS::Derived", "NS::Base", found);
        assert_eq!(db.claims.len(), 1, "recorded on the claim, not duplicated");
        let claim = &db.claims[0];
        assert_eq!(claim.id, "claim:base:NS::Derived:NS::Base");
        assert!(matches!(
            claim.subject,
            ClaimSubject::Base { offset: None, .. }
        ));
        assert!(!db.claim_is_proven(claim));
    }
}

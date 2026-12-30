//! Coverage scorecard: how much of each analyzed binary Windissect has proven.
//!
//! `score-semantic` measures precision against an oracle: are the verified
//! facts right? This measures coverage: of everything the IR knows exists,
//! how much is proven? It reads only the IR proof graph and the semantic
//! projection, so a release can record its numbers and the next one can be
//! compared against them.
//!
//! A semantic projection on disk is used only when its analysis manifest
//! names the same binary as the IR. Anything else (no manifest, another
//! binary, a malformed hash) is refused with the reason, and the IR's own
//! semantic section is counted instead.

#[cfg(test)]
use crate::model::Usability;
use crate::model::{ClaimSubject, Database, SemanticModel, SemanticStatus};
use anyhow::{Context, Result};
use serde::Serialize;
use serde_json::Value;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

/// Proven-versus-total for one kind of fact.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct Ratio {
    pub proven: u64,
    pub total: u64,
}

impl Ratio {
    const fn add(&mut self, proven: bool) {
        self.total += 1;
        if proven {
            self.proven += 1;
        }
    }

    const fn merge(&mut self, other: Self) {
        self.proven += other.proven;
        self.total += other.total;
    }

    /// Percentage proven, or `None` when there is nothing to prove.
    pub fn percent(self) -> Option<f64> {
        if self.total == 0 {
            return None;
        }
        Some(ratio_percent(self.proven, self.total))
    }
}

/// Verified-versus-candidate counts from the semantic projection.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct SemanticCounts {
    pub verified: u64,
    pub candidate: u64,
    pub withheld: u64,
}

impl SemanticCounts {
    const fn add(&mut self, status: SemanticStatus) {
        match status {
            SemanticStatus::Verified => self.verified += 1,
            SemanticStatus::Candidate => self.candidate += 1,
            SemanticStatus::Withheld => self.withheld += 1,
        }
    }

    const fn merge(&mut self, other: Self) {
        self.verified += other.verified;
        self.candidate += other.candidate;
        self.withheld += other.withheld;
    }

    const fn total(self) -> u64 {
        self.verified + self.candidate + self.withheld
    }
}

/// Coverage numbers for one module (or, summed, for the whole corpus).
#[derive(Debug, Clone, Default, Serialize)]
pub struct ModuleScore {
    pub module: String,
    pub symbols: u64,
    pub functions: u64,
    /// Claims usable as verified, over every claim in the proof graph.
    pub claims: Ratio,
    /// The same split per claim subject kind (`member`, `vtable-slot`, ...).
    pub claims_by_kind: BTreeMap<String, Ratio>,
    /// Vtable slots whose target resolves to a single function.
    pub vtable_slots_resolved: Ratio,
    /// Recovered types with certain confidence.
    pub types_certain: Ratio,
    pub classes: SemanticCounts,
    pub enums: SemanticCounts,
    pub open_conflicts: u64,
    /// The semantic projection the class and enum counts came from; `None` when
    /// they came from the IR's own semantic section.
    pub semantic_source: Option<String>,
    /// Why a projection found on disk was not used, if one was refused.
    pub semantic_refused: Option<String>,
}

impl ModuleScore {
    fn merge(&mut self, other: &Self) {
        self.symbols += other.symbols;
        self.functions += other.functions;
        self.claims.merge(other.claims);
        for (kind, ratio) in &other.claims_by_kind {
            self.claims_by_kind
                .entry(kind.clone())
                .or_default()
                .merge(*ratio);
        }
        self.vtable_slots_resolved
            .merge(other.vtable_slots_resolved);
        self.types_certain.merge(other.types_certain);
        self.classes.merge(other.classes);
        self.enums.merge(other.enums);
        self.open_conflicts += other.open_conflicts;
    }
}

/// The scorecard for a set of modules plus their corpus total.
#[derive(Debug, Clone, Serialize)]
pub struct Scorecard {
    pub modules: Vec<ModuleScore>,
    pub total: ModuleScore,
}

/// A count as stored in the scorecard. `usize` fits in `u64` on every target
/// Windissect builds for; saturate rather than wrap if that ever changes.
fn count(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// Score one IR. `semantic` is the projection to count classes and enums
/// from; when absent, the IR's own semantic section is used.
pub fn score_module(module: &str, db: &Database, semantic: Option<&SemanticModel>) -> ModuleScore {
    let mut score = ModuleScore {
        module: module.to_owned(),
        symbols: count(db.symbols.len()),
        functions: count(db.functions.len()),
        ..ModuleScore::default()
    };

    let proven = db.proven_claim_ids();
    for claim in &db.claims {
        let verified = proven.contains(claim.id.as_str());
        score.claims.add(verified);
        score
            .claims_by_kind
            .entry(subject_kind(&claim.subject).to_owned())
            .or_default()
            .add(verified);
    }

    for vtable in &db.vtables {
        let Some(entries) = vtable.get("entries").and_then(Value::as_array) else {
            continue;
        };
        for entry in entries {
            // Resolved only when rtti says so explicitly and the target is a real
            // address: a missing flag or a missing RVA counts as unresolved.
            let unambiguous = entry.get("target_ambiguous").and_then(Value::as_bool) == Some(false);
            let has_target = entry.get("target_rva").and_then(Value::as_u64).is_some();
            score.vtable_slots_resolved.add(unambiguous && has_target);
        }
    }

    for ty in &db.types {
        let certain = ty.get("confidence").and_then(Value::as_str) == Some("certain");
        score.types_certain.add(certain);
    }

    let semantic = semantic.unwrap_or(&db.semantic);
    for class in &semantic.classes {
        score.classes.add(class.status);
    }
    for enumeration in &semantic.enums {
        score.enums.add(enumeration.status);
    }

    for conflict in &db.conflicts {
        if !conflict.resolved {
            score.open_conflicts += 1;
        }
    }
    score
}

const fn subject_kind(subject: &ClaimSubject) -> &'static str {
    match subject {
        ClaimSubject::Member { .. } => "member",
        ClaimSubject::ObjectSize { .. } => "object-size",
        ClaimSubject::Signature { .. } => "signature",
        ClaimSubject::Base { .. } => "base",
        ClaimSubject::Property { .. } => "property",
        ClaimSubject::VtableSlot { .. } => "vtable-slot",
        ClaimSubject::EnumValue { .. } => "enum-value",
        ClaimSubject::Callable { .. } => "callable",
        ClaimSubject::Text { .. } => "text",
        ClaimSubject::Syscall { .. } => "syscall",
    }
}

/// Expand the inputs into IR files: files are taken as-is, a workspace
/// directory contributes every `ir/*.json`, any other directory its `*.json`.
/// A directory entry that cannot be read is an error, not a skipped file.
pub fn collect_irs(inputs: &[PathBuf]) -> Result<Vec<PathBuf>> {
    let mut irs = Vec::new();
    for input in inputs {
        if input.is_file() {
            irs.push(input.clone());
            continue;
        }
        let dir = if input.join("ir").is_dir() {
            input.join("ir")
        } else {
            input.clone()
        };
        let mut found = Vec::new();
        let listing =
            std::fs::read_dir(&dir).with_context(|| format!("reading {}", dir.display()))?;
        for entry in listing {
            let path = entry
                .with_context(|| format!("reading an entry of {}", dir.display()))?
                .path();
            if path.extension().is_some_and(|ext| ext == "json") {
                found.push(path);
            }
        }
        found.sort();
        irs.extend(found);
    }
    Ok(irs)
}

/// The projection to count a module's classes and enums from.
pub enum Projection {
    /// No semantic directory next to the IR.
    Absent,
    /// A projection whose manifest names the IR's binary.
    Matched { path: PathBuf, model: SemanticModel },
    /// A projection exists but cannot be shown to belong to this IR.
    Refused { path: PathBuf, reason: String },
}

/// The workspace keeps the semantic projection beside the IR:
/// `<workspace>/ir/<stem>.json` pairs with `<workspace>/semantic/<stem>/`,
/// which holds `semantic.json` and the `analysis-manifest.json` naming the
/// binary it was built from. The projection is used only when that manifest's
/// `binary_sha256` matches the IR's.
pub fn projection_for(ir: &Path, db: &Database) -> Result<Projection> {
    let (Some(stem), Some(workspace)) = (ir.file_stem(), ir.parent().and_then(Path::parent)) else {
        return Ok(Projection::Absent);
    };
    let dir = workspace.join("semantic").join(stem);
    let semantic = dir.join("semantic.json");
    if !semantic.is_file() {
        return Ok(Projection::Absent);
    }
    let refuse = |reason: String| {
        Ok(Projection::Refused {
            path: semantic.clone(),
            reason,
        })
    };
    let manifest_path = dir.join("analysis-manifest.json");
    if !manifest_path.is_file() {
        return refuse(
            "no analysis-manifest.json names its binary (re-run refine --semantic)".into(),
        );
    }
    let manifest: Value = serde_json::from_slice(
        &std::fs::read(&manifest_path)
            .with_context(|| format!("reading {}", manifest_path.display()))?,
    )
    .with_context(|| format!("parsing {}", manifest_path.display()))?;
    if manifest.get("schema").and_then(Value::as_u64) != Some(1) {
        return refuse("unsupported analysis-manifest schema".into());
    }
    let Some(recorded) = manifest.get("binary_sha256").and_then(Value::as_str) else {
        return refuse("analysis-manifest.json has no binary_sha256".into());
    };
    if !same_sha256_hex(db.binary.sha256.as_deref(), recorded) {
        return refuse(format!(
            "built from binary {recorded}, but the IR is {}",
            db.binary.sha256.as_deref().unwrap_or("unhashed")
        ));
    }
    let model = serde_json::from_slice(
        &std::fs::read(&semantic).with_context(|| format!("reading {}", semantic.display()))?,
    )
    .with_context(|| format!("parsing {}", semantic.display()))?;
    Ok(Projection::Matched {
        path: semantic,
        model,
    })
}

/// True only when both are 64-digit hex SHA-256 values naming the same bytes.
/// A missing or malformed hash never matches.
fn same_sha256_hex(ir: Option<&str>, recorded: &str) -> bool {
    const HEX_LEN: usize = 64;
    let Some(ir) = ir else {
        return false;
    };
    if ir.len() != HEX_LEN || recorded.len() != HEX_LEN {
        return false;
    }
    if !ir.bytes().all(|b| b.is_ascii_hexdigit())
        || !recorded.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return false;
    }
    ir.eq_ignore_ascii_case(recorded)
}

/// Build the scorecard from already-scored modules.
pub fn assemble(modules: Vec<ModuleScore>) -> Scorecard {
    let mut total = ModuleScore {
        module: "TOTAL".to_owned(),
        ..ModuleScore::default()
    };
    for module in &modules {
        total.merge(module);
    }
    Scorecard { modules, total }
}

fn ratio_percent(proven: u64, total: u64) -> f64 {
    #[expect(
        clippy::cast_precision_loss,
        reason = "fact counts stay far below 2^52, where the conversion is exact"
    )]
    let value = proven as f64 * 100.0 / total as f64;
    value
}

fn cell(ratio: Ratio) -> String {
    ratio.percent().map_or_else(
        || "-".to_owned(),
        |percent| format!("{}/{} {percent:5.1}%", ratio.proven, ratio.total),
    )
}

fn semantic_cell(counts: SemanticCounts) -> String {
    if counts.total() == 0 {
        "-".to_owned()
    } else {
        format!("{}/{}", counts.verified, counts.total())
    }
}

const COLUMNS: usize = 7;

fn table_row(m: &ModuleScore) -> [String; COLUMNS] {
    [
        m.module.clone(),
        cell(m.claims),
        cell(m.vtable_slots_resolved),
        cell(m.types_certain),
        semantic_cell(m.classes),
        semantic_cell(m.enums),
        m.open_conflicts.to_string(),
    ]
}

/// One table line: the first column left-aligned, the rest right-aligned.
fn table_line(out: &mut String, values: &[String; COLUMNS], widths: &[usize; COLUMNS]) {
    for i in 0..COLUMNS {
        let (value, width) = (&values[i], widths[i]);
        if i == 0 {
            let _ = write!(out, "{value:<width$}");
        } else {
            let _ = write!(out, "  {value:>width$}");
        }
    }
    out.push('\n');
}

/// A fixed-width table for the terminal.
pub fn render_table(card: &Scorecard) -> String {
    let header = [
        "module",
        "claims proven",
        "vtable slots resolved",
        "types certain",
        "classes v/all",
        "enums v/all",
        "conflicts",
    ]
    .map(str::to_owned);
    let mut rows = Vec::with_capacity(card.modules.len());
    for module in &card.modules {
        rows.push(table_row(module));
    }
    let total = table_row(&card.total);

    let mut widths = [0usize; COLUMNS];
    for row in std::iter::once(&header)
        .chain(&rows)
        .chain(std::iter::once(&total))
    {
        for i in 0..COLUMNS {
            widths[i] = widths[i].max(row[i].len());
        }
    }
    let rule = widths.map(|w| "-".repeat(w));

    let mut out = String::new();
    table_line(&mut out, &header, &widths);
    table_line(&mut out, &rule, &widths);
    for row in &rows {
        table_line(&mut out, row, &widths);
    }
    if !rows.is_empty() {
        table_line(&mut out, &rule, &widths);
    }
    table_line(&mut out, &total, &widths);
    out
}

/// A Markdown version of the table, with the per-kind claim split for the total.
pub fn render_markdown(card: &Scorecard) -> String {
    let mut out = String::from(
        "# Windissect coverage scorecard\n\n\
         | Module | Claims proven | Vtable slots resolved | Types certain | Classes verified/all | Enums verified/all | Open conflicts |\n\
         |---|---:|---:|---:|---:|---:|---:|\n",
    );
    for m in card.modules.iter().chain(std::iter::once(&card.total)) {
        let name = if m.module == "TOTAL" {
            "**Total**".to_owned()
        } else {
            format!("`{}`", m.module)
        };
        let _ = writeln!(
            out,
            "| {name} | {} | {} | {} | {} | {} | {} |",
            cell(m.claims),
            cell(m.vtable_slots_resolved),
            cell(m.types_certain),
            semantic_cell(m.classes),
            semantic_cell(m.enums),
            m.open_conflicts
        );
    }
    out.push_str("\n## Claims by kind (total)\n\n| Kind | Proven |\n|---|---:|\n");
    for (kind, ratio) in &card.total.claims_by_kind {
        let _ = writeln!(out, "| `{kind}` | {} |", cell(*ratio));
    }
    let mut refused = String::new();
    for m in &card.modules {
        if let Some(reason) = &m.semantic_refused {
            let _ = writeln!(refused, "- `{}`: {reason}", m.module);
        }
    }
    if !refused.is_empty() {
        out.push_str("\n## Semantic projections not used\n\n");
        out.push_str(&refused);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{BinaryInfo, Claim, ClaimStatus, SemanticClass, SemanticEnum};
    use serde_json::json;

    fn claim(id: &str, subject: ClaimSubject, usability: Usability) -> Claim {
        Claim {
            id: id.to_owned(),
            subject,
            status: ClaimStatus::Observed,
            usability,
            evidence_ids: Vec::new(),
            proof_id: None,
        }
    }

    fn slot(slot: u32) -> ClaimSubject {
        ClaimSubject::VtableSlot {
            owner: "C".to_owned(),
            table_rva: 0x1000,
            table_object_offset: None,
            slot,
            target_rva: 0x2000,
        }
    }

    fn semantic_class(status: SemanticStatus) -> SemanticClass {
        serde_json::from_value(json!({ "qualified_name": "C", "status": status })).unwrap()
    }

    fn semantic_enum(status: SemanticStatus) -> SemanticEnum {
        serde_json::from_value(json!({ "qualified_name": "E", "status": status, "values": [] }))
            .unwrap()
    }

    #[test]
    fn counts_claims_slots_types_and_conflicts() {
        let db = Database {
            claims: vec![
                claim("a", slot(0), Usability::Verified),
                claim("b", slot(1), Usability::MetadataOnly),
                claim(
                    "c",
                    ClaimSubject::Text {
                        category: "x".into(),
                        text: "y".into(),
                    },
                    Usability::MetadataOnly,
                ),
            ],
            vtables: vec![json!({ "entries": [
                { "target_rva": 4096, "target_ambiguous": false },
                { "target_rva": 4096, "target_ambiguous": true },
                { "target_rva": null, "target_ambiguous": false },
                { "target_rva": 4096 },
                { "target_rva": "0x1000", "target_ambiguous": false },
            ]})],
            types: vec![json!({ "confidence": "certain" }), json!({ "name": "T" })],
            conflicts: serde_json::from_value(json!([
                { "id": "k1", "claim_ids": [], "reason": "r", "resolved": false },
                { "id": "k2", "claim_ids": [], "reason": "r", "resolved": true },
            ]))
            .unwrap(),
            ..Database::default()
        };

        let score = score_module("m", &db, None);
        assert_eq!(
            score.claims,
            Ratio {
                proven: 0,
                total: 3
            }
        );
        assert_eq!(
            score.claims_by_kind["vtable-slot"],
            Ratio {
                proven: 0,
                total: 2
            }
        );
        assert_eq!(
            score.claims_by_kind["text"],
            Ratio {
                proven: 0,
                total: 1
            }
        );
        // Only the first slot is resolved: a missing flag, a null RVA and an RVA
        // that is not a number all count as unresolved.
        assert_eq!(
            score.vtable_slots_resolved,
            Ratio {
                proven: 1,
                total: 5
            }
        );
        assert_eq!(
            score.types_certain,
            Ratio {
                proven: 1,
                total: 2
            }
        );
        assert_eq!(score.open_conflicts, 1);
    }

    #[test]
    fn semantic_projection_overrides_the_ir_section() {
        let mut db = Database::default();
        db.semantic.classes = vec![semantic_class(SemanticStatus::Verified)];
        let projection = SemanticModel {
            classes: vec![
                semantic_class(SemanticStatus::Verified),
                semantic_class(SemanticStatus::Candidate),
            ],
            enums: vec![semantic_enum(SemanticStatus::Candidate)],
            ..SemanticModel::default()
        };
        let from_ir = score_module("m", &db, None);
        assert_eq!(from_ir.classes.verified, 1);
        assert_eq!(from_ir.classes.total(), 1);
        let from_file = score_module("m", &db, Some(&projection));
        assert_eq!(
            from_file.classes,
            SemanticCounts {
                verified: 1,
                candidate: 1,
                withheld: 0
            }
        );
        assert_eq!(from_file.enums.candidate, 1);
    }

    /// A workspace with `ir/m.json` and `semantic/m/`, optionally with a manifest.
    fn workspace(manifest: Option<&Value>) -> (PathBuf, PathBuf) {
        use std::sync::atomic::{AtomicU32, Ordering};
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let root = std::env::temp_dir().join(format!(
            "windissect-scorecard-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&root);
        let semantic = root.join("semantic").join("m");
        std::fs::create_dir_all(&semantic).unwrap();
        std::fs::create_dir_all(root.join("ir")).unwrap();
        std::fs::write(
            semantic.join("semantic.json"),
            serde_json::to_vec(&json!({ "classes": [], "enums": [] })).unwrap(),
        )
        .unwrap();
        if let Some(manifest) = manifest {
            std::fs::write(
                semantic.join("analysis-manifest.json"),
                serde_json::to_vec(manifest).unwrap(),
            )
            .unwrap();
        }
        let ir = root.join("ir").join("m.json");
        (root, ir)
    }

    fn db_with_hash(hash: Option<&str>) -> Database {
        Database {
            binary: BinaryInfo {
                sha256: hash.map(str::to_owned),
                ..BinaryInfo::default()
            },
            ..Database::default()
        }
    }

    #[test]
    fn a_projection_is_used_only_when_its_manifest_names_the_ir_binary() {
        let hash = "ab".repeat(32);
        let db = db_with_hash(Some(&hash));

        let same = json!({ "schema": 1, "binary_sha256": hash.to_uppercase() });
        let (root, ir) = workspace(Some(&same));
        let matched = projection_for(&ir, &db).unwrap();
        let _ = std::fs::remove_dir_all(&root);
        assert!(matches!(matched, Projection::Matched { .. }));

        let refused = |manifest: Option<&Value>, db: &Database| {
            let (root, ir) = workspace(manifest);
            let result = projection_for(&ir, db).unwrap();
            let _ = std::fs::remove_dir_all(&root);
            match result {
                Projection::Refused { reason, .. } => reason,
                Projection::Matched { .. } => panic!("used a projection it cannot match"),
                Projection::Absent => panic!("missed the projection"),
            }
        };
        assert!(refused(None, &db).contains("no analysis-manifest.json"));
        let other = json!({ "schema": 1, "binary_sha256": "cd".repeat(32) });
        assert!(refused(Some(&other), &db).contains("built from binary"));
        assert!(refused(Some(&json!({ "schema": 1 })), &db).contains("no binary_sha256"));
        assert!(
            refused(Some(&json!({ "schema": 2, "binary_sha256": hash })), &db).contains("schema")
        );
        // An IR without a hash can never be shown to match.
        assert!(refused(Some(&same), &db_with_hash(None)).contains("built from binary"));
        assert!(
            refused(Some(&same), &db_with_hash(Some("not-a-hash"))).contains("built from binary")
        );
    }

    #[test]
    fn no_semantic_directory_is_absent_not_refused() {
        let root = std::env::temp_dir().join(format!(
            "windissect-scorecard-absent-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(root.join("ir")).unwrap();
        let ir = root.join("ir").join("m.json");
        let result = projection_for(&ir, &Database::default()).unwrap();
        let _ = std::fs::remove_dir_all(&root);
        assert!(matches!(result, Projection::Absent));
    }

    #[test]
    fn total_sums_modules_and_table_has_a_total_row() {
        let mut a = ModuleScore {
            module: "a".into(),
            ..ModuleScore::default()
        };
        a.claims = Ratio {
            proven: 3,
            total: 4,
        };
        a.claims_by_kind.insert(
            "member".into(),
            Ratio {
                proven: 3,
                total: 4,
            },
        );
        let mut b = ModuleScore {
            module: "b".into(),
            semantic_refused: Some("no analysis-manifest.json".into()),
            ..ModuleScore::default()
        };
        b.claims = Ratio {
            proven: 1,
            total: 4,
        };
        b.claims_by_kind.insert(
            "member".into(),
            Ratio {
                proven: 1,
                total: 4,
            },
        );
        b.open_conflicts = 2;
        let card = assemble(vec![a, b]);
        assert_eq!(
            card.total.claims,
            Ratio {
                proven: 4,
                total: 8
            }
        );
        assert_eq!(
            card.total.claims_by_kind["member"],
            Ratio {
                proven: 4,
                total: 8
            }
        );
        assert_eq!(card.total.open_conflicts, 2);
        let table = render_table(&card);
        assert!(table.contains("TOTAL"));
        assert!(table.contains("4/8  50.0%"));
        let markdown = render_markdown(&card);
        assert!(markdown.contains("| **Total** |"));
        assert!(markdown.contains("- `b`: no analysis-manifest.json"));
    }
}

//! Loads what the window shows from an IR file and shapes it into tables.
//! IR can run to gigabytes; anything not declared here (instruction streams,
//! CFG edges, evidence bodies) is skipped by the parser without being kept.

use std::collections::HashMap;
use std::fs::File;
use std::io::BufReader;
use std::path::Path;

use serde::Deserialize;
use serde_json::Value;

#[derive(Default, Deserialize)]
pub struct Binary {
    pub file: Option<String>,
    pub sha256: Option<String>,
    pub timestamp: Option<String>,
    pub pdb_name: Option<String>,
    pub pdb_guid: Option<String>,
    pub pdb_age: Option<u32>,
    pub machine: Option<String>,
    pub image_base: Option<u64>,
    pub image_size: Option<u64>,
    pub entry_point_rva: Option<u32>,
    #[serde(default)]
    pub dependencies: Vec<String>,
}

/// Which tool wrote the IR, when, and in what schema.
#[derive(Default)]
pub struct IrInfo {
    pub schema: Option<u32>,
    pub tool: Option<String>,
    pub generated: Option<String>,
}

#[derive(Deserialize)]
struct Symbol {
    id: Option<String>,
    demangled: Option<String>,
    mangled: Option<String>,
    rva: Option<u64>,
    size: Option<u64>,
    kind: Option<String>,
    provenance: Option<String>,
    confidence: Option<String>,
    exported: Option<bool>,
    sig: Option<Signature>,
    /// CRT/STL/ETW boilerplate rather than the binary's own code.
    #[serde(default)]
    library: bool,
    /// Symbol ids that call this one, and that this one calls; imported names it calls.
    #[serde(default)]
    callers: Vec<String>,
    #[serde(default)]
    calls: Vec<String>,
    #[serde(default)]
    imports: Vec<String>,
}

#[derive(Deserialize)]
struct TypeText {
    text: Option<String>,
}

#[derive(Deserialize)]
struct Signature {
    access: Option<String>,
    storage: Option<String>,
    callconv: Option<String>,
    ret: Option<TypeText>,
    class: Option<String>,
    method: Option<String>,
    namespace: Option<String>,
    #[serde(default)]
    params: Vec<TypeText>,
    #[serde(default)]
    is_const: bool,
}

#[derive(Deserialize)]
struct Function {
    rva: Option<u64>,
    size: Option<u64>,
    #[serde(default)]
    symbol_ids: Vec<String>,
}

#[derive(Deserialize)]
struct Observation {
    offset: Option<u64>,
    width: Option<u64>,
    access: Option<String>,
    confidence: Option<String>,
    evidence_symbol: Option<String>,
}

#[derive(Deserialize)]
struct Layout {
    name: Option<String>,
    kind: Option<String>,
    complete_layout: Option<bool>,
    source: Option<String>,
    note: Option<String>,
    #[serde(default)]
    observations: Vec<Observation>,
}

#[derive(Deserialize)]
struct Candidate {
    id: Option<String>,
    name: Option<String>,
}

#[derive(Deserialize)]
struct Slot {
    slot: Option<u64>,
    target_id: Option<String>,
    #[serde(default)]
    target_candidates: Vec<Candidate>,
    /// A slot without the flag is ambiguous: only rtti's explicit `false` resolves it.
    #[serde(default = "flag_missing_means_ambiguous")]
    target_ambiguous: bool,
    #[serde(default)]
    is_thunk: bool,
}

#[derive(Deserialize)]
struct VTable {
    demangled: Option<String>,
    mangled: Option<String>,
    rva: Option<u64>,
    confidence: Option<String>,
    #[serde(default)]
    entries: Vec<Slot>,
}

#[derive(Deserialize)]
struct Claim {
    id: Option<String>,
    status: Option<String>,
    usability: Option<String>,
    subject: Option<Value>,
    proof_id: Option<String>,
    #[serde(default)]
    evidence_ids: Vec<String>,
}

#[derive(Deserialize)]
struct ProofRecord {
    id: String,
    #[serde(default)]
    rule_id: Option<String>,
    passed: bool,
    obligations: Vec<ObligationRecord>,
}
#[derive(Deserialize)]
struct ObligationRecord {
    satisfied: bool,
}
/// The evidence record's header only: its observation body can be large, and is left to
/// the parser to skip.
#[derive(Deserialize)]
struct EvidenceRecord {
    id: String,
    #[serde(default)]
    kind: Option<Value>,
    #[serde(default)]
    tool: Option<Value>,
    #[serde(default)]
    rule_id: Option<String>,
    #[serde(default)]
    location: Option<Value>,
}

#[derive(Default, Deserialize)]
struct SemanticFile {
    #[serde(default)]
    classes: Vec<Value>,
    #[serde(default)]
    enums: Vec<Value>,
    #[serde(default)]
    aliases: Vec<Value>,
    #[serde(default)]
    diagnostics: Vec<String>,
}

/// The Electron app (src/electron.rs ElectronApp), as its lists of records.
#[derive(Default, Deserialize)]
struct ElectronFile {
    #[serde(default)]
    host_binaries: Vec<Value>,
    #[serde(default)]
    archives: Vec<Value>,
    #[serde(default)]
    loaders: Vec<Value>,
    #[serde(default)]
    electron_apis: Vec<Value>,
    #[serde(default)]
    ipc_channels: Vec<Value>,
    #[serde(default)]
    dynamic_ipc_sites: Vec<Value>,
    #[serde(default)]
    context_bridges: Vec<Value>,
}

#[derive(Deserialize)]
struct Conflict {
    id: Option<String>,
    reason: Option<String>,
    #[serde(default)]
    resolved: bool,
    #[serde(default)]
    claim_ids: Vec<String>,
}

#[derive(Deserialize)]
struct IrFile {
    #[serde(default)]
    schema: Option<u32>,
    #[serde(default)]
    tool: Option<String>,
    #[serde(default)]
    generated: Option<String>,
    #[serde(default)]
    properties: Vec<Value>,
    #[serde(default)]
    capabilities: Vec<Value>,
    #[serde(default)]
    reference_candidates: Vec<Value>,
    #[serde(default)]
    recovery_jobs: Vec<Value>,
    #[serde(default)]
    pdb_records: Vec<Value>,
    #[serde(default)]
    semantic: SemanticFile,
    #[serde(default)]
    electron: Option<ElectronFile>,
    #[serde(default)]
    binary: Binary,
    #[serde(default)]
    symbols: Vec<Symbol>,
    #[serde(default)]
    functions: Vec<Function>,
    #[serde(default)]
    types: Vec<Layout>,
    #[serde(default)]
    vtables: Vec<VTable>,
    #[serde(default)]
    classes: Vec<Value>,
    #[serde(default)]
    enums: Vec<Value>,
    #[serde(default)]
    claims: Vec<Claim>,
    #[serde(default)]
    evidence: Vec<EvidenceRecord>,
    #[serde(default)]
    proofs: Vec<ProofRecord>,
    #[serde(default)]
    claim_dependencies: HashMap<String, Vec<String>>,
    #[serde(default)]
    conflicts: Vec<Conflict>,
}

/// How much a row can be trusted, shown as a coloured dot.
#[derive(Clone, Copy, PartialEq)]
pub enum Tone {
    Good,
    Neutral,
    Weak,
    Bad,
}

/// One block of the inspector.
pub enum Detail {
    /// A short property: label on the left, value on the right.
    Prop(String, String),
    /// A long or code-like value under its label.
    Code(String, String),
    /// Like Code, but only its first line shows until expanded.
    Fold(String, String),
    /// A list of records, e.g. a layout's fields or a vtable's slots. Each row
    /// may carry a dim second line (`notes`), such as the mangled source.
    Table {
        title: String,
        headers: Vec<String>,
        rows: Vec<Vec<String>>,
        notes: Vec<String>,
        total: usize,
    },
}

pub struct Row {
    pub name: String,
    /// Inspector heading when the name is long, e.g. the method alone.
    pub title: Option<String>,
    /// Shown under the heading, e.g. the class.
    pub subtitle: Option<String>,
    /// Extra text search also matches (the full declaration).
    pub search: String,
    pub cols: [String; 3],
    pub tone: Tone,
    pub detail: Vec<Detail>,
}

pub struct Table {
    pub title: &'static str,
    pub description: &'static str,
    pub headers: [&'static str; 3],
    /// Column widths; 0 hides a column.
    pub widths: [f32; 3],
    pub empty: &'static str,
    pub rows: Vec<Row>,
}

pub struct Summary {
    pub binary: Binary,
    pub info: IrInfo,
    pub tables: Vec<Table>,
}

const MAX_SUBROWS: usize = 256;

fn hex(v: Option<u64>) -> String {
    v.map(|v| format!("0x{v:08X}")).unwrap_or_default()
}

fn text(v: &Option<String>) -> String {
    v.clone().unwrap_or_default()
}

fn props(items: Vec<(&'static str, String)>) -> Vec<Detail> {
    items
        .into_iter()
        .filter(|(_, v)| !v.is_empty())
        .map(|(k, v)| Detail::Prop(k.to_string(), v))
        .collect()
}

const fn flag_missing_means_ambiguous() -> bool {
    true
}

/// A symbol's `confidence` (model.rs `Confidence`: certain, likely, tentative) as a tone.
/// The other words are what older IRs and other sections use for the same three levels.
/// A missing or unknown label is weak, never neutral: the display must not look more
/// certain than the IR says.
fn tone_of(confidence: Option<&str>) -> Tone {
    match confidence {
        Some("certain" | "verified" | "proven") => Tone::Good,
        Some("likely" | "corroborated") => Tone::Neutral,
        _ => Tone::Weak,
    }
}

/// The claim statuses the engine writes; anything else (or nothing) is not a claim it made.
const CLAIM_STATUSES: [&str; 5] = [
    "observed",
    "derived",
    "corroborated",
    "candidate",
    "rejected",
];

/// Tone for a claim row, after `check_claim_labels` has demoted unproven `verified` labels to
/// `unproven`. Only a proven claim is good; the engine's other usability is `metadata-only`.
fn claim_tone(status: Option<&str>, usability: Option<&str>) -> Tone {
    let Some(status) = status.filter(|s| CLAIM_STATUSES.contains(s)) else {
        return Tone::Weak;
    };
    if status == "rejected" {
        return Tone::Bad;
    }
    match usability {
        Some("verified" | "metadata-only") if status == "candidate" => Tone::Weak,
        Some("verified") => Tone::Good,
        Some("metadata-only") => Tone::Neutral,
        _ => Tone::Weak,
    }
}

fn compact(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Object(map) => map
            .iter()
            .map(|(k, v)| format!("{k}: {}", compact(v)))
            .collect::<Vec<_>>()
            .join("\n"),
        other => other.to_string(),
    }
}

/// The readable form of a symbol id, falling back to the id itself.
fn readable<'a>(names: &HashMap<&str, &'a str>, id: &'a str) -> &'a str {
    names.get(id).copied().unwrap_or(id)
}

/// `ret Class<T>::Method(args) const` -> `Method`. Template arguments and
/// parameter lists can themselves hold spaces, `::` and parentheses, so
/// separators only count outside every `<...>` and `(...)`.
fn short_name(full: &str) -> String {
    let s = full.trim();
    let chars: Vec<(usize, char)> = s.char_indices().collect();
    // The parameter list is the last top-level parenthesised group.
    let (mut angle, mut paren) = (0i32, 0i32);
    let mut params_at = None;
    for &(i, c) in &chars {
        match c {
            '<' => angle += 1,
            '>' => angle = (angle - 1).max(0),
            '(' => {
                if angle == 0 && paren == 0 {
                    params_at = Some(i);
                }
                paren += 1;
            }
            ')' => paren = (paren - 1).max(0),
            _ => {}
        }
    }
    let head = &s[..params_at.unwrap_or(s.len())];
    // The name starts after the last top-level `::` or space.
    // MSVC quotes special names: `vector deleting destructor'.
    let (mut angle, mut paren, mut quote) = (0i32, 0i32, 0i32);
    let mut start = 0;
    let bytes = head.as_bytes();
    for (i, c) in head.char_indices() {
        let top = angle == 0 && paren == 0 && quote == 0;
        match c {
            '`' => quote += 1,
            '\'' if quote > 0 => quote -= 1,
            '<' if quote == 0 => angle += 1,
            '>' if quote == 0 => angle = (angle - 1).max(0),
            '(' if quote == 0 => paren += 1,
            ')' if quote == 0 => paren = (paren - 1).max(0),
            ':' if top && bytes.get(i + 1) == Some(&b':') => start = i + 2,
            ' ' if top => start = i + 1,
            _ => {}
        }
    }
    let name = head[start.min(head.len())..].trim();
    if name.is_empty() {
        head.trim().to_string()
    } else {
        name.to_string()
    }
}

/// Long template arguments collapsed to `<…>`, short ones kept:
/// `A<B<C>, D>::f<int>` -> `A<…>::f<int>`.
pub fn collapse_templates(text: &str) -> String {
    const KEEP: usize = 12;
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < chars.len() {
        if chars[i] != '<' {
            out.push(chars[i]);
            i += 1;
            continue;
        }
        // Find the matching '>'.
        let mut depth = 0usize;
        let mut end = chars.len();
        for (j, c) in chars.iter().enumerate().skip(i) {
            match c {
                '<' => depth += 1,
                '>' => {
                    depth -= 1;
                    if depth == 0 {
                        end = j;
                        break;
                    }
                }
                _ => {}
            }
        }
        let inner = end.saturating_sub(i + 1);
        if inner <= KEEP && end < chars.len() {
            out.extend(&chars[i..=end]);
        } else {
            out.push_str("<\u{2026}>");
        }
        i = end + 1;
    }
    out
}

/// The declaration laid out like source: one parameter per line.
fn pretty_declaration(sig: &Signature, fallback: &str) -> String {
    let mut head = Vec::new();
    for p in [&sig.access, &sig.storage].into_iter().flatten() {
        head.push(p.trim_end_matches(':').to_string());
    }
    if let Some(ret) = sig.ret.as_ref().and_then(|r| r.text.clone()) {
        head.push(ret);
    }
    if let Some(cc) = &sig.callconv {
        head.push(cc.clone());
    }
    let owner = sig.class.clone().or_else(|| sig.namespace.clone());
    let Some(method) = &sig.method else {
        return fallback.to_string();
    };
    let qualified = match owner {
        Some(o) => format!("{o}::{method}"),
        None => method.clone(),
    };
    let params = if sig.params.is_empty() {
        "()".to_string()
    } else {
        let list: Vec<String> = sig
            .params
            .iter()
            .map(|p| format!("    {}", p.text.clone().unwrap_or_default()))
            .collect();
        format!("(\n{}\n)", list.join(",\n"))
    };
    let mut text = String::new();
    if !head.is_empty() {
        text.push_str(&head.join(" "));
        text.push('\n');
    }
    text.push_str(&qualified);
    text.push_str(&params);
    if sig.is_const {
        text.push_str(" const");
    }
    text
}

/// A list of symbol ids as an inspector table of their names (the id when it has none).
fn xref_table(title: &str, ids: &[String], names: &HashMap<&str, &str>) -> Option<Detail> {
    if ids.is_empty() {
        return None;
    }
    Some(Detail::Table {
        title: title.into(),
        headers: vec!["symbol".into()],
        rows: ids
            .iter()
            .take(MAX_SUBROWS)
            .map(|id| {
                vec![collapse_templates(
                    names.get(id.as_str()).copied().unwrap_or(id),
                )]
            })
            .collect(),
        notes: Vec::new(),
        total: ids.len(),
    })
}

fn symbols_table(symbols: &[Symbol], names: &HashMap<&str, &str>) -> Table {
    let rows = symbols
        .iter()
        .map(|s| {
            let full = s
                .demangled
                .clone()
                .or_else(|| s.mangled.clone())
                .or_else(|| s.id.clone())
                .unwrap_or_else(|| "?".into());
            let sig = s.sig.as_ref().filter(|g| g.method.is_some());
            // List and heading: `Class<…>::Method<…>` reads; the declaration does not.
            let (name, title, subtitle) = match sig {
                Some(g) => {
                    let method = collapse_templates(g.method.as_deref().unwrap_or_default());
                    let owner = g
                        .class
                        .as_deref()
                        .or(g.namespace.as_deref())
                        .map(collapse_templates);
                    let name = match &owner {
                        Some(o) => format!("{o}::{method}"),
                        None => method.clone(),
                    };
                    (name, Some(method), owner)
                }
                None => (full.clone(), None, None),
            };
            let mut detail = props(vec![
                ("Kind", text(&s.kind)),
                ("RVA", hex(s.rva)),
                (
                    "Size",
                    s.size.map(|v| format!("{v} bytes")).unwrap_or_default(),
                ),
                ("Source", text(&s.provenance)),
                ("Confidence", text(&s.confidence)),
                (
                    "Exported",
                    s.exported
                        .map(|e| if e { "yes" } else { "no" }.to_string())
                        .unwrap_or_default(),
                ),
            ]);
            if let Some(g) = sig {
                detail.extend(props(vec![
                    (
                        "Access",
                        g.access
                            .clone()
                            .map(|a| a.trim_end_matches(':').to_string())
                            .unwrap_or_default(),
                    ),
                    ("Storage", text(&g.storage)),
                    ("Calling conv", text(&g.callconv)),
                    (
                        "Returns",
                        g.ret
                            .as_ref()
                            .and_then(|r| r.text.as_deref())
                            .map(collapse_templates)
                            .unwrap_or_default(),
                    ),
                    (
                        "Namespace",
                        g.namespace
                            .as_deref()
                            .map(collapse_templates)
                            .unwrap_or_default(),
                    ),
                    (
                        "Const",
                        if g.is_const {
                            "yes".into()
                        } else {
                            String::new()
                        },
                    ),
                ]));
                if !g.params.is_empty() {
                    let types: Vec<String> = g
                        .params
                        .iter()
                        .map(|p| p.text.clone().unwrap_or_default())
                        .collect();
                    detail.push(Detail::Table {
                        title: "Parameters".into(),
                        headers: vec!["#".into(), "type".into()],
                        rows: types
                            .iter()
                            .enumerate()
                            .map(|(i, t)| vec![i.to_string(), collapse_templates(t)])
                            .collect(),
                        notes: types
                            .iter()
                            .map(|t| {
                                if collapse_templates(t) != *t {
                                    t.clone()
                                } else {
                                    String::new()
                                }
                            })
                            .collect(),
                        total: types.len(),
                    });
                }
                detail.push(Detail::Fold(
                    "Declaration".into(),
                    pretty_declaration(g, &full),
                ));
            } else if s.demangled.is_some() {
                detail.push(Detail::Fold("Declaration".into(), full.clone()));
            }
            detail.extend(xref_table("Calls", &s.calls, names));
            detail.extend(xref_table("Called by", &s.callers, names));
            if !s.imports.is_empty() {
                detail.push(Detail::Code(
                    "Imports it calls".into(),
                    s.imports
                        .iter()
                        .take(MAX_SUBROWS)
                        .cloned()
                        .collect::<Vec<_>>()
                        .join("\n"),
                ));
            }
            if let Some(m) = &s.mangled {
                detail.push(Detail::Fold("Mangled".into(), m.clone()));
            }
            Row {
                search: full,
                name,
                title,
                subtitle,
                cols: [text(&s.kind), text(&s.provenance), hex(s.rva)],
                tone: tone_of(s.confidence.as_deref()),
                detail,
            }
        })
        .collect();
    Table {
        title: "Symbols",
        description: "Every named address: exports, and with a PDB, internal functions, methods and data.",
        headers: ["kind", "source", "rva"],
        widths: [90., 70., 92.],
        empty: "No symbols were recovered.",
        rows,
    }
}

/// Classes as the CLI's `classes` command sees them: symbols grouped by the class their
/// signature names (namespace-qualified), CRT/STL boilerplate left out, ranked by members.
fn classes_table(symbols: &[Symbol]) -> Table {
    let mut groups: HashMap<String, Vec<&Symbol>> = HashMap::new();
    for s in symbols.iter().filter(|s| !s.library) {
        let Some(class) = s.sig.as_ref().and_then(|g| g.class.as_deref()) else {
            continue;
        };
        let namespace = s.sig.as_ref().and_then(|g| g.namespace.as_deref());
        let key = match namespace {
            Some(ns) if !ns.is_empty() => format!("{ns}::{class}"),
            _ => class.to_string(),
        };
        groups.entry(key).or_default().push(s);
    }
    let mut groups: Vec<(String, Vec<&Symbol>)> = groups.into_iter().collect();
    groups.sort_by(|a, b| b.1.len().cmp(&a.1.len()).then_with(|| a.0.cmp(&b.0)));
    let rows = groups
        .into_iter()
        .map(|(name, members)| {
            let exported = members.iter().filter(|s| s.exported == Some(true)).count();
            let certain = members
                .iter()
                .filter(|s| s.confidence.as_deref() == Some("certain"))
                .count();
            let detail = vec![Detail::Table {
                title: "Members".into(),
                headers: vec!["member".into(), "kind".into(), "rva".into()],
                rows: members
                    .iter()
                    .take(MAX_SUBROWS)
                    .map(|s| {
                        vec![
                            collapse_templates(
                                s.sig
                                    .as_ref()
                                    .and_then(|g| g.method.as_deref())
                                    .or(s.demangled.as_deref())
                                    .unwrap_or("?"),
                            ),
                            text(&s.kind),
                            hex(s.rva),
                        ]
                    })
                    .collect(),
                notes: Vec::new(),
                total: members.len(),
            }];
            Row {
                search: name.clone(),
                name: collapse_templates(&name),
                title: None,
                subtitle: None,
                cols: [
                    members.len().to_string(),
                    exported.to_string(),
                    String::new(),
                ],
                tone: if certain == members.len() {
                    Tone::Good
                } else {
                    Tone::Neutral
                },
                detail,
            }
        })
        .collect();
    Table {
        title: "Classes",
        description: "Classes named by the binary's symbols, with their members (as `windissect classes` lists them).",
        headers: ["members", "exported", ""],
        widths: [80., 80., 0.],
        empty: "No symbol names a class (an exports-only C DLL has none).",
        rows,
    }
}

fn functions_table(functions: &[Function], names: &HashMap<&str, &str>) -> Table {
    let rows = functions
        .iter()
        .map(|f| {
            let all: Vec<&str> = f.symbol_ids.iter().map(|id| readable(names, id)).collect();
            let name = all
                .first()
                .map(|n| n.to_string())
                .unwrap_or_else(|| format!("sub_{:X}", f.rva.unwrap_or(0)));
            let mut detail = props(vec![
                ("RVA", hex(f.rva)),
                (
                    "Size",
                    f.size.map(|v| format!("{v} bytes")).unwrap_or_default(),
                ),
                ("Names", f.symbol_ids.len().to_string()),
            ]);
            if all.len() > 1 {
                detail.push(Detail::Table {
                    title: "Same code, other names".into(),
                    headers: vec!["name".into()],
                    rows: all[1..]
                        .iter()
                        .take(MAX_SUBROWS)
                        .map(|n| vec![short_name(n)])
                        .collect(),
                    notes: all[1..]
                        .iter()
                        .take(MAX_SUBROWS)
                        .map(|n| n.to_string())
                        .collect(),
                    total: all.len() - 1,
                });
            }
            Row {
                title: None,
                subtitle: None,
                search: String::new(),
                name,
                cols: [
                    f.size.map(|v| v.to_string()).unwrap_or_default(),
                    match f.symbol_ids.len() {
                        0 => "unnamed".into(),
                        1 => String::new(),
                        n => format!("{n} names"),
                    },
                    hex(f.rva),
                ],
                tone: if f.symbol_ids.is_empty() {
                    Tone::Weak
                } else {
                    Tone::Good
                },
                detail,
            }
        })
        .collect();
    Table {
        title: "Functions",
        description: "Recovered function bodies, by address. Identical code shared by several names is listed once.",
        headers: ["bytes", "aliases", "rva"],
        widths: [60., 70., 92.],
        empty: "No function boundaries were recovered.",
        rows,
    }
}

fn types_table(types: &[Layout], names: &HashMap<&str, &str>) -> Table {
    let rows = types
        .iter()
        .map(|t| {
            let mut fields: Vec<&Observation> = t.observations.iter().collect();
            fields.sort_by_key(|o| (o.offset.unwrap_or(0), o.width.unwrap_or(0)));
            let distinct = {
                let mut offsets: Vec<u64> = fields.iter().filter_map(|o| o.offset).collect();
                offsets.dedup();
                offsets.len()
            };
            let complete = t.complete_layout == Some(true);
            let mut detail = props(vec![
                (
                    "Layout",
                    if complete {
                        "complete".into()
                    } else {
                        "partial".into()
                    },
                ),
                ("Offsets", distinct.to_string()),
                ("Observations", t.observations.len().to_string()),
                ("Source", text(&t.source)),
                ("Kind", text(&t.kind)),
            ]);
            if let Some(note) = &t.note {
                detail.push(Detail::Code("Note".into(), note.clone()));
            }
            if !fields.is_empty() {
                detail.push(Detail::Table {
                    title: "Observed fields".into(),
                    headers: vec![
                        "offset".into(),
                        "size".into(),
                        "access".into(),
                        "trust".into(),
                        "seen in".into(),
                    ],
                    rows: fields
                        .iter()
                        .take(MAX_SUBROWS)
                        .map(|o| {
                            let source = o
                                .evidence_symbol
                                .as_deref()
                                .map(|id| short_name(readable(names, id)));
                            vec![
                                format!("+0x{:X}", o.offset.unwrap_or(0)),
                                format!("{}B", o.width.unwrap_or(0)),
                                text(&o.access),
                                text(&o.confidence),
                                source.unwrap_or_default(),
                            ]
                        })
                        .collect(),
                    notes: fields
                        .iter()
                        .take(MAX_SUBROWS)
                        .map(|o| {
                            o.evidence_symbol
                                .as_deref()
                                .map(|id| readable(names, id).to_string())
                                .unwrap_or_default()
                        })
                        .collect(),
                    total: fields.len(),
                });
            }
            Row {
                title: None,
                subtitle: None,
                search: String::new(),
                name: text(&t.name),
                cols: [
                    if distinct == 0 {
                        "none".into()
                    } else {
                        distinct.to_string()
                    },
                    if complete {
                        "complete".into()
                    } else {
                        "partial".into()
                    },
                    String::new(),
                ],
                tone: if complete {
                    Tone::Good
                } else if distinct == 0 {
                    Tone::Weak
                } else {
                    Tone::Neutral
                },
                detail,
            }
        })
        .collect();
    Table {
        title: "Types",
        description: "Object layouts inferred from how code uses `this`: proven offsets and widths, never guessed sizes.",
        headers: ["offsets", "layout", ""],
        widths: [70., 80., 0.],
        empty: "No type layouts were recovered.",
        rows,
    }
}

/// Full names a slot may point to: its target, or every candidate when
/// identical code makes it ambiguous.
fn slot_names(e: &Slot, names: &HashMap<&str, &str>) -> Vec<String> {
    if let Some(id) = &e.target_id {
        return vec![readable(names, id).to_string()];
    }
    e.target_candidates
        .iter()
        .filter_map(|c| {
            c.name
                .clone()
                .or_else(|| c.id.as_deref().map(|id| readable(names, id).to_string()))
        })
        .collect()
}

fn slot_target(e: &Slot, names: &HashMap<&str, &str>) -> String {
    let all = slot_names(e, names);
    match all.len() {
        0 => "unknown".into(),
        1 => short_name(&all[0]),
        n => format!("{} +{}", short_name(&all[0]), n - 1),
    }
}

fn slot_note(e: &Slot, names: &HashMap<&str, &str>) -> String {
    slot_names(e, names).join("\n")
}

fn vtables_table(vtables: &[VTable], names: &HashMap<&str, &str>) -> Table {
    let rows = vtables
        .iter()
        .map(|v| {
            let ambiguous = v.entries.iter().filter(|e| e.target_ambiguous).count();
            let mut detail = props(vec![
                ("RVA", hex(v.rva)),
                ("Slots", v.entries.len().to_string()),
                ("Ambiguous", ambiguous.to_string()),
                ("Confidence", text(&v.confidence)),
            ]);
            if let Some(m) = &v.mangled {
                detail.push(Detail::Code("Mangled".into(), m.clone()));
            }
            if !v.entries.is_empty() {
                detail.push(Detail::Table {
                    title: "Slots".into(),
                    headers: vec!["#".into(), "flags".into(), "target".into()],
                    rows: v
                        .entries
                        .iter()
                        .take(MAX_SUBROWS)
                        .map(|e| {
                            let target = slot_target(e, names);
                            let flags = match (e.target_ambiguous, e.is_thunk) {
                                (true, true) => "ambig thunk",
                                (true, false) => "ambig",
                                (false, true) => "thunk",
                                _ => "",
                            };
                            vec![e.slot.unwrap_or(0).to_string(), flags.to_string(), target]
                        })
                        .collect(),
                    notes: v
                        .entries
                        .iter()
                        .take(MAX_SUBROWS)
                        .map(|e| slot_note(e, names))
                        .collect(),
                    total: v.entries.len(),
                });
            }
            Row {
                title: None,
                subtitle: None,
                search: String::new(),
                name: v
                    .demangled
                    .clone()
                    .or_else(|| v.mangled.clone())
                    .unwrap_or_default(),
                cols: [
                    v.entries.len().to_string(),
                    if ambiguous > 0 {
                        format!("{ambiguous} ambiguous")
                    } else {
                        "exact".into()
                    },
                    hex(v.rva),
                ],
                tone: if ambiguous > 0 {
                    Tone::Weak
                } else {
                    tone_of(v.confidence.as_deref())
                },
                detail,
            }
        })
        .collect();
    Table {
        title: "VTables",
        description: "Virtual function tables and what each slot points to. Ambiguous slots share identical code.",
        headers: ["slots", "targets", "rva"],
        widths: [50., 100., 92.],
        empty: "No vtables were recovered.",
        rows,
    }
}

/// Classes and enums vary by producer, so they are shown field by field.
/// Every field of a JSON record for the inspector, but `skip`: scalars as properties, lists
/// of records as sub-tables (first four keys as columns), other lists and objects as code.
fn record_details(r: &Value, skip: &[&str]) -> Vec<Detail> {
    let mut detail = Vec::new();
    let Some(map) = r.as_object() else {
        return detail;
    };
    for (key, value) in map {
        if skip.contains(&key.as_str()) {
            continue;
        }
        let label = key.replace('_', " ");
        match value {
            Value::Array(items) if items.iter().all(Value::is_object) && !items.is_empty() => {
                let headers: Vec<String> = items[0]
                    .as_object()
                    .map(|o| o.keys().take(4).cloned().collect())
                    .unwrap_or_default();
                detail.push(Detail::Table {
                    title: label,
                    rows: items
                        .iter()
                        .take(MAX_SUBROWS)
                        .map(|item| {
                            headers
                                .iter()
                                .map(|h| item.get(h.as_str()).map(compact).unwrap_or_default())
                                .collect()
                        })
                        .collect(),
                    headers,
                    notes: Vec::new(),
                    total: items.len(),
                });
            }
            Value::Array(items) if items.is_empty() => {}
            Value::Array(items) => detail.push(Detail::Code(
                label,
                items
                    .iter()
                    .take(MAX_SUBROWS)
                    .map(compact)
                    .collect::<Vec<_>>()
                    .join("\n"),
            )),
            Value::Null => {}
            Value::Object(_) => detail.push(Detail::Code(label, compact(value))),
            other => detail.push(Detail::Prop(label, compact(other))),
        }
    }
    detail
}

/// A field for a column: a dotted path into the record; a list shows its length.
fn field_text(r: &Value, path: &str) -> String {
    let mut v = r;
    for part in path.split('.') {
        match v.get(part) {
            Some(next) => v = next,
            None => return String::new(),
        }
    }
    match v {
        Value::Array(items) => items.len().to_string(),
        Value::Null => String::new(),
        other => compact(other),
    }
}

/// The tone a status-like word stands for, across the IR's record kinds (semantic status,
/// capability status, recovery job state, proof outcome).
fn status_tone(word: &str) -> Tone {
    match word {
        "verified" | "supported" | "satisfied" | "passed" | "true" | "certain" => Tone::Good,
        "candidate" | "partial" | "pending" | "tentative" | "open" => Tone::Weak,
        "failed" | "rejected" | "unsupported" | "false" | "conflicting" => Tone::Bad,
        _ => Tone::Neutral,
    }
}

/// How a section of plain JSON records is shown.
struct RecordView {
    title: &'static str,
    description: &'static str,
    empty: &'static str,
    /// Tried in order for the row's name.
    name: &'static [&'static str],
    /// Column headers and the field each reads ("" for no column).
    cols: [(&'static str, &'static str); 3],
    /// The field whose word sets the row's tone.
    tone: Option<&'static str>,
}

fn records_table(view: &RecordView, records: &[Value]) -> Table {
    let rows = records
        .iter()
        .map(|r| {
            let name = view
                .name
                .iter()
                .map(|k| field_text(r, k))
                .find(|s| !s.is_empty())
                .unwrap_or_else(|| "?".into());
            let cols = view.cols.map(|(_, key)| {
                if key.is_empty() {
                    String::new()
                } else {
                    field_text(r, key)
                }
            });
            let tone = view
                .tone
                .map_or(Tone::Neutral, |key| status_tone(&field_text(r, key)));
            Row {
                title: None,
                subtitle: None,
                search: cols.join(" "),
                name,
                cols,
                tone,
                detail: record_details(r, &[]),
            }
        })
        .collect();
    let width = |h: &str| if h.is_empty() { 0. } else { 120. };
    Table {
        title: view.title,
        description: view.description,
        headers: view.cols.map(|(h, _)| h),
        widths: view.cols.map(|(h, _)| width(h)),
        empty: view.empty,
        rows,
    }
}

fn generic_table(
    title: &'static str,
    description: &'static str,
    empty: &'static str,
    records: &[Value],
) -> Table {
    let rows = records
        .iter()
        .map(|r| {
            let name = r
                .get("qualified_name")
                .or_else(|| r.get("name"))
                .and_then(Value::as_str)
                .unwrap_or("?")
                .to_string();
            let count_of = |key: &str| r.get(key).and_then(Value::as_array).map(Vec::len);
            let first = count_of("values")
                .map(|n| format!("{n} values"))
                .or_else(|| count_of("members").map(|n| format!("{n} members")))
                .or_else(|| r.get("property_count").map(|n| format!("{n} props")))
                .unwrap_or_default();
            let detail = record_details(r, &["name", "qualified_name"]);
            Row {
                title: None,
                subtitle: None,
                search: String::new(),
                name,
                cols: [first, String::new(), String::new()],
                tone: Tone::Neutral,
                detail,
            }
        })
        .collect();
    Table {
        title,
        description,
        headers: ["", "", ""],
        widths: [100., 0., 0.],
        empty,
        rows,
    }
}

fn claims_table(claims: &[Claim]) -> Table {
    let rows = claims
        .iter()
        .map(|c| {
            let subject = c.subject.as_ref();
            let kind = subject
                .and_then(|s| s.get("kind"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let owner = subject
                .and_then(|s| s.get("owner").or_else(|| s.get("name")))
                .and_then(Value::as_str)
                .map(str::to_string);
            let mut detail = props(vec![
                ("Status", text(&c.status)),
                ("Usability", text(&c.usability)),
                ("Claim", text(&c.id)),
                ("Proof", text(&c.proof_id)),
            ]);
            if let Some(Value::Object(map)) = subject {
                detail.push(Detail::Table {
                    title: "Subject".into(),
                    headers: vec!["field".into(), "value".into()],
                    rows: map
                        .iter()
                        .map(|(k, v)| vec![k.replace('_', " "), compact(v)])
                        .collect(),
                    notes: Vec::new(),
                    total: map.len(),
                });
            }
            Row {
                title: None,
                subtitle: None,
                search: String::new(),
                name: owner.unwrap_or_else(|| text(&c.id)),
                cols: [kind, text(&c.status), text(&c.usability)],
                tone: claim_tone(c.status.as_deref(), c.usability.as_deref()),
                detail,
            }
        })
        .collect();
    Table {
        title: "Claims",
        description: "Every fact the IR asserts, its proof, and whether it is safe to build against.",
        headers: ["subject", "status", "usability"],
        widths: [130., 100., 90.],
        empty: "No claims: this IR carries no proof graph.",
        rows,
    }
}

fn conflicts_table(conflicts: &[Conflict]) -> Table {
    let rows = conflicts
        .iter()
        .map(|c| {
            let mut detail = props(vec![
                (
                    "State",
                    if c.resolved {
                        "resolved".into()
                    } else {
                        "open".into()
                    },
                ),
                ("Conflict", text(&c.id)),
            ]);
            if let Some(reason) = &c.reason {
                detail.push(Detail::Code("Reason".into(), reason.clone()));
            }
            if !c.claim_ids.is_empty() {
                detail.push(Detail::Table {
                    title: "Claims involved".into(),
                    headers: vec!["claim".into()],
                    rows: c.claim_ids.iter().map(|id| vec![id.clone()]).collect(),
                    notes: Vec::new(),
                    total: c.claim_ids.len(),
                });
            }
            Row {
                title: None,
                subtitle: None,
                search: String::new(),
                name: text(&c.reason),
                cols: [
                    if c.resolved {
                        "resolved".into()
                    } else {
                        "open".into()
                    },
                    c.claim_ids.len().to_string(),
                    String::new(),
                ],
                tone: if c.resolved { Tone::Neutral } else { Tone::Bad },
                detail,
            }
        })
        .collect();
    Table {
        title: "Conflicts",
        description: "Where evidence disagrees. Windissect withholds the fact rather than pick a side.",
        headers: ["state", "claims", ""],
        widths: [70., 60., 0.],
        empty: "No conflicts recorded.",
        rows,
    }
}

fn check_claim_labels(ir: &mut IrFile) {
    use std::collections::HashSet;
    let evidence: HashSet<_> = ir.evidence.iter().map(|e| e.id.as_str()).collect();
    let proofs: HashSet<_> = ir
        .proofs
        .iter()
        .filter(|p| {
            p.passed && !p.obligations.is_empty() && p.obligations.iter().all(|o| o.satisfied)
        })
        .map(|p| p.id.as_str())
        .collect();
    let conflicts: HashSet<_> = ir
        .conflicts
        .iter()
        .filter(|c| !c.resolved)
        .flat_map(|c| c.claim_ids.iter().map(String::as_str))
        .collect();
    let mut proven = HashSet::new();
    loop {
        let before = proven.len();
        for claim in &ir.claims {
            let Some(id) = claim.id.as_deref() else {
                continue;
            };
            if claim.usability.as_deref() == Some("verified")
                && claim.status.as_deref().is_some_and(|s| {
                    s != "rejected" && s != "candidate" && CLAIM_STATUSES.contains(&s)
                })
                && !claim.evidence_ids.is_empty()
                && claim
                    .evidence_ids
                    .iter()
                    .all(|id| evidence.contains(id.as_str()))
                && claim
                    .proof_id
                    .as_deref()
                    .is_some_and(|id| proofs.contains(id))
                && !conflicts.contains(id)
                && ir
                    .claim_dependencies
                    .get(id)
                    .is_none_or(|deps| deps.iter().all(|id| proven.contains(id.as_str())))
            {
                proven.insert(id.to_owned());
            }
        }
        if before == proven.len() {
            break;
        }
    }
    for claim in &mut ir.claims {
        if claim.usability.as_deref() == Some("verified")
            && !claim.id.as_ref().is_some_and(|id| proven.contains(id))
        {
            // Marked verified, but nothing in the proof graph backs it (model.rs
            // claim_is_proven): say so in a word the CLI's own reports use.
            claim.usability = Some("unproven".into());
        }
    }
}

pub fn load(path: &Path) -> anyhow::Result<Summary> {
    let file = File::open(path)?;
    let mut ir: IrFile = serde_json::from_reader(BufReader::with_capacity(1 << 20, file))?;
    check_claim_labels(&mut ir);
    let names: HashMap<&str, &str> = ir
        .symbols
        .iter()
        .filter_map(|s| {
            Some((
                s.id.as_deref()?,
                s.demangled.as_deref().or(s.mangled.as_deref())?,
            ))
        })
        .collect();
    let tables = vec![
        symbols_table(&ir.symbols, &names),
        classes_table(&ir.symbols),
        functions_table(&ir.functions, &names),
        types_table(&ir.types, &names),
        vtables_table(&ir.vtables, &names),
        // Not the CLI's `classes`, which groups symbols by their class: these are the
        // classes a binary registers properties for at run time (or WinRT types, from a
        // .winmd), so most native DLLs have none.
        generic_table(
            "Reflected classes",
            "Classes with reflected properties (getters and setters the binary registers by name).",
            "This binary registers no reflected classes. Classes from symbol names are under Symbols.",
            &ir.classes,
        ),
        generic_table(
            "Enums",
            "Enumerations with their named values.",
            "No enums were recovered.",
            &ir.enums,
        ),
        claims_table(&ir.claims),
        conflicts_table(&ir.conflicts),
    ];
    drop(names);
    let mut tables = tables;
    tables.extend(extra_tables(&ir));
    Ok(Summary {
        binary: ir.binary,
        info: IrInfo {
            schema: ir.schema,
            tool: ir.tool,
            generated: ir.generated,
        },
        tables,
    })
}

/// The rest of the IR, each section only when it has records: the proof graph's evidence
/// and proofs, the semantic model, analyzer capabilities, reflected properties, reference
/// work, raw PDB records and, for an Electron app, its archives, APIs and IPC.
fn extra_tables(ir: &IrFile) -> Vec<Table> {
    let evidence: Vec<Value> = ir
        .evidence
        .iter()
        .map(|e| {
            serde_json::json!({
                "id": e.id,
                "kind": e.kind,
                "tool": e.tool,
                "rule_id": e.rule_id,
                "location": e.location,
            })
        })
        .collect();
    let proofs: Vec<Value> = ir
        .proofs
        .iter()
        .map(|p| {
            serde_json::json!({
                "id": p.id,
                "rule_id": p.rule_id,
                "passed": p.passed,
                "obligations": p.obligations.len(),
                "satisfied": p.obligations.iter().filter(|o| o.satisfied).count(),
            })
        })
        .collect();
    let mut sections: Vec<(RecordView, &[Value])> = vec![
        (
            RecordView {
                title: "Semantic classes",
                description: "Classes, structs and unions with proven layouts: fields, bases and vtables, each backed by claims.",
                empty: "",
                name: &["qualified_name", "name"],
                cols: [("Kind", "kind"), ("Size", "size"), ("Status", "status")],
                tone: Some("status"),
            },
            &ir.semantic.classes,
        ),
        (
            RecordView {
                title: "Semantic enums",
                description: "Enumerations with proven values.",
                empty: "",
                name: &["qualified_name", "name"],
                cols: [
                    ("Underlying", "underlying_type"),
                    ("Values", "values"),
                    ("Status", "status"),
                ],
                tone: Some("status"),
            },
            &ir.semantic.enums,
        ),
        (
            RecordView {
                title: "Semantic aliases",
                description: "Type aliases the semantic model resolved.",
                empty: "",
                name: &["name"],
                cols: [("Target", "target"), ("Status", "status"), ("", "")],
                tone: Some("status"),
            },
            &ir.semantic.aliases,
        ),
        (
            RecordView {
                title: "Evidence",
                description: "Observations the claims rest on: which rule saw what, and where. Bodies stay in the IR file.",
                empty: "",
                name: &["id"],
                cols: [
                    ("Kind", "kind"),
                    ("Rule", "rule_id"),
                    ("RVA", "location.rva"),
                ],
                tone: None,
            },
            &evidence,
        ),
        (
            RecordView {
                title: "Proofs",
                description: "Rule checks over evidence; a claim is verified only when its proof passed.",
                empty: "",
                name: &["id"],
                cols: [
                    ("Rule", "rule_id"),
                    ("Obligations", "obligations"),
                    ("Passed", "passed"),
                ],
                tone: Some("passed"),
            },
            &proofs,
        ),
        (
            RecordView {
                title: "Capabilities",
                description: "What each analyzer could and could not do on this binary, and why.",
                empty: "",
                name: &["id"],
                cols: [
                    ("Status", "status"),
                    ("Analyzer", "analyzer"),
                    ("Reason", "reason"),
                ],
                tone: Some("status"),
            },
            &ir.capabilities,
        ),
        (
            RecordView {
                title: "Properties",
                description: "Reflected properties the binary registers by name.",
                empty: "",
                name: &["qualified_name", "name", "id"],
                cols: [("Class", "class"), ("Type", "type"), ("", "")],
                tone: None,
            },
            &ir.properties,
        ),
        (
            RecordView {
                title: "Recovery jobs",
                description: "Work the recovery plan still has open: a reference signature waiting for evidence.",
                empty: "",
                name: &["id"],
                cols: [("Kind", "kind"), ("State", "state"), ("Method", "method")],
                tone: Some("state"),
            },
            &ir.recovery_jobs,
        ),
        (
            RecordView {
                title: "Reference candidates",
                description: "Declarations from a reference corpus matched to this binary's symbols; candidates, never proof.",
                empty: "",
                name: &["method", "id"],
                cols: [
                    ("Class", "class"),
                    ("Signature", "signature"),
                    ("Source", "source_file"),
                ],
                tone: None,
            },
            &ir.reference_candidates,
        ),
        (
            RecordView {
                title: "PDB records",
                description: "Raw records read from the PDB.",
                empty: "",
                name: &["name", "kind", "id"],
                cols: [("Kind", "kind"), ("", ""), ("", "")],
                tone: None,
            },
            &ir.pdb_records,
        ),
    ];
    if let Some(app) = &ir.electron {
        let views: [(RecordView, &[Value]); 7] = [
            (
                RecordView {
                    title: "Electron binaries",
                    description: "The app's host executables and the Electron and Chromium versions they carry.",
                    empty: "",
                    name: &["path"],
                    cols: [
                        ("Version", "product_version"),
                        ("Electron", "electron_version"),
                        ("Chromium", "chromium_version"),
                    ],
                    tone: None,
                },
                &app.host_binaries,
            ),
            (
                RecordView {
                    title: "Archives",
                    description: "The app's .asar archives: files, integrity and package.json.",
                    empty: "",
                    name: &["path"],
                    cols: [
                        ("Role", "role"),
                        ("Files", "file_count"),
                        ("Integrity ok", "integrity_valid"),
                    ],
                    tone: None,
                },
                &app.archives,
            ),
            (
                RecordView {
                    title: "Loaders",
                    description: "How the app's entry scripts load their code.",
                    empty: "",
                    name: &["path", "file", "name"],
                    cols: [("Kind", "kind"), ("", ""), ("", "")],
                    tone: None,
                },
                &app.loaders,
            ),
            (
                RecordView {
                    title: "Electron APIs",
                    description: "Electron APIs the app's code uses, and where.",
                    empty: "",
                    name: &["api"],
                    cols: [
                        ("Namespace", "namespace"),
                        ("Calls", "call_count"),
                        ("Provenance", "provenance"),
                    ],
                    tone: None,
                },
                &app.electron_apis,
            ),
            (
                RecordView {
                    title: "IPC channels",
                    description: "Named IPC channels between the app's processes.",
                    empty: "",
                    name: &["channel"],
                    cols: [
                        ("Directions", "directions"),
                        ("Calls", "call_count"),
                        ("Resolution", "resolution"),
                    ],
                    tone: None,
                },
                &app.ipc_channels,
            ),
            (
                RecordView {
                    title: "Dynamic IPC",
                    description: "IPC calls whose channel name is computed at run time.",
                    empty: "",
                    name: &["expression"],
                    cols: [("Operation", "operation"), ("Count", "count"), ("", "")],
                    tone: None,
                },
                &app.dynamic_ipc_sites,
            ),
            (
                RecordView {
                    title: "Context bridges",
                    description: "APIs the preload scripts expose to web content.",
                    empty: "",
                    name: &["api_key"],
                    cols: [("Sources", "sources"), ("", ""), ("", "")],
                    tone: None,
                },
                &app.context_bridges,
            ),
        ];
        sections.extend(views);
    }
    let mut out: Vec<Table> = sections
        .iter()
        .filter(|(_, records)| !records.is_empty())
        .map(|(view, records)| records_table(view, records))
        .collect();
    if !ir.semantic.diagnostics.is_empty() {
        let diagnostics: Vec<Value> = ir
            .semantic
            .diagnostics
            .iter()
            .map(|d| serde_json::json!({ "message": d }))
            .collect();
        out.push(records_table(
            &RecordView {
                title: "Semantic diagnostics",
                description: "Why the semantic model withheld or downgraded something.",
                empty: "",
                name: &["message"],
                cols: [("", ""), ("", ""), ("", "")],
                tone: None,
            },
            &diagnostics,
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::short_name;

    #[test]
    fn unknown_or_missing_labels_are_weak_not_neutral() {
        use super::{Tone, claim_tone, tone_of};
        assert!(tone_of(Some("certain")) == Tone::Good);
        assert!(tone_of(Some("likely")) == Tone::Neutral);
        assert!(tone_of(None) == Tone::Weak);
        assert!(tone_of(Some("unproven")) == Tone::Weak);
        assert!(claim_tone(Some("observed"), Some("verified")) == Tone::Good);
        assert!(claim_tone(Some("observed"), Some("metadata-only")) == Tone::Neutral);
        assert!(claim_tone(Some("candidate"), Some("verified")) == Tone::Weak);
        assert!(claim_tone(Some("candidate"), Some("metadata-only")) == Tone::Weak);
        assert!(claim_tone(Some("observed"), Some("unproven")) == Tone::Weak);
        assert!(claim_tone(Some("observed"), None) == Tone::Weak);
        assert!(claim_tone(None, Some("verified")) == Tone::Weak);
        assert!(claim_tone(Some("made-up"), Some("verified")) == Tone::Weak);
        assert!(claim_tone(Some("rejected"), Some("verified")) == Tone::Bad);
    }

    #[test]
    fn a_slot_without_the_flag_is_ambiguous() {
        let slot: super::Slot = serde_json::from_value(serde_json::json!({ "slot": 0 })).unwrap();
        assert!(slot.target_ambiguous);
        let slot: super::Slot =
            serde_json::from_value(serde_json::json!({ "target_ambiguous": false })).unwrap();
        assert!(!slot.target_ambiguous);
    }

    /// The GUI's copy of the engine's proven-claim rule: one claim per way it can fail, plus two
    /// that pass, so a drift from `Database::proven_claim_ids` shows up here.
    #[test]
    fn claim_labels_follow_the_engine_rule() {
        let claim = |id: &str, status: Option<&str>, proof: &str, evidence: &str| {
            let mut c = serde_json::json!({
                "id": id, "usability": "verified",
                "proof_id": proof, "evidence_ids": [evidence],
            });
            if let Some(status) = status {
                c["status"] = status.into();
            }
            c
        };
        let mut ir: super::IrFile = serde_json::from_value(serde_json::json!({
            "evidence": [{ "id": "e" }],
            "proofs": [
                { "id": "ok", "passed": true, "obligations": [{ "satisfied": true }] },
                { "id": "empty", "passed": true, "obligations": [] },
                { "id": "open", "passed": true, "obligations": [{ "satisfied": false }] },
            ],
            "conflicts": [{ "claim_ids": ["conflicted"], "resolved": false }],
            "claim_dependencies": { "dependent": ["no-status"], "chained": ["proven"] },
            "claims": [
                claim("proven", Some("observed"), "ok", "e"),
                claim("chained", Some("derived"), "ok", "e"),
                claim("no-status", None, "ok", "e"),
                claim("unknown-status", Some("guessed"), "ok", "e"),
                claim("candidate", Some("candidate"), "ok", "e"),
                claim("rejected", Some("rejected"), "ok", "e"),
                claim("no-obligations", Some("observed"), "empty", "e"),
                claim("open-obligation", Some("observed"), "open", "e"),
                claim("missing-evidence", Some("observed"), "ok", "gone"),
                claim("conflicted", Some("observed"), "ok", "e"),
                claim("dependent", Some("observed"), "ok", "e"),
            ],
        }))
        .unwrap();
        super::check_claim_labels(&mut ir);
        let mut verified = Vec::new();
        for c in &ir.claims {
            if c.usability.as_deref() == Some("verified") {
                verified.push(c.id.clone().unwrap_or_default());
            }
        }
        assert_eq!(verified, ["proven", "chained"]);
    }

    #[test]
    fn collapses_only_long_template_arguments() {
        use super::collapse_templates;
        assert_eq!(
            collapse_templates("struct _tlgWrapperByVal<4> const &"),
            "struct _tlgWrapperByVal<4> const &"
        );
        assert_eq!(
            collapse_templates("A<struct B<int>, class C<long>>::f<int>"),
            "A<\u{2026}>::f<int>"
        );
        assert_eq!(collapse_templates("plain"), "plain");
    }

    #[test]
    fn short_names_survive_templates_and_parameters() {
        assert_eq!(
            short_name("public: long __cdecl BUXButtonCollection::ShowNextPage(void)"),
            "ShowNextPage"
        );
        assert_eq!(
            short_name(
                "public: virtual void * __cdecl wistd::__function::__func<class <lambda_8d>, bool __cdecl (void *, unsigned int)>::`vector deleting destructor'(unsigned int)"
            ),
            "`vector deleting destructor'"
        );
        assert_eq!(
            short_name("protected: long __cdecl A<int, B<C> >::Get(struct X *) const"),
            "Get"
        );
        assert_eq!(short_name("_tlgEnableCallback"), "_tlgEnableCallback");
    }

    #[test]
    fn extra_sections_appear_only_with_records() {
        let path = std::env::temp_dir().join(format!("wd-gui-ir-{}.json", std::process::id()));
        std::fs::write(
            &path,
            r#"{
                "schema": 3, "tool": "t", "generated": "now",
                "binary": {"file": "x.dll", "sha256": "ab", "image_base": 4096},
                "semantic": {"classes": [{"qualified_name": "A::B", "kind": "class", "size": 8, "status": "verified"}]},
                "capabilities": [{"id": "pdb", "status": "failed", "analyzer": "extract", "reason": "no pdb"}],
                "evidence": [{"id": "e1", "kind": "pdb-type", "rule_id": "r", "location": {"rva": 16}, "observation": {"big": [1, 2, 3]}}],
                "electron": {"ipc_channels": [{"channel": "ping", "directions": ["send"], "call_count": 2}]}
            }"#,
        )
        .unwrap();
        let summary = super::load(&path).unwrap();
        let _ = std::fs::remove_file(&path);
        let titles: Vec<&str> = summary.tables.iter().map(|t| t.title).collect();
        for want in [
            "Semantic classes",
            "Capabilities",
            "Evidence",
            "IPC channels",
        ] {
            assert!(titles.contains(&want), "{want} missing from {titles:?}");
        }
        for absent in ["Proofs", "Recovery jobs", "Archives", "Semantic enums"] {
            assert!(!titles.contains(&absent), "{absent} shown without records");
        }
        let classes = summary
            .tables
            .iter()
            .find(|t| t.title == "Semantic classes")
            .unwrap();
        assert_eq!(classes.rows[0].name, "A::B");
        assert_eq!(
            classes.rows[0].cols,
            ["class".to_string(), "8".into(), "verified".into()]
        );
        assert!(classes.rows[0].tone == super::Tone::Good);
        let caps = summary
            .tables
            .iter()
            .find(|t| t.title == "Capabilities")
            .unwrap();
        assert!(caps.rows[0].tone == super::Tone::Bad);
        let evidence = summary
            .tables
            .iter()
            .find(|t| t.title == "Evidence")
            .unwrap();
        assert_eq!(evidence.rows[0].cols[2], "16");
        assert_eq!(summary.info.schema, Some(3));
        assert_eq!(summary.binary.image_base, Some(4096));
    }

    /// Loads a real IR: `WINDISSECT_GUI_IR=<ir.json> cargo test -p windissect-gui --release
    /// -- --ignored --nocapture loads_a_real_ir` prints each section's row count and the time.
    #[test]
    #[ignore = "needs an IR file in WINDISSECT_GUI_IR"]
    fn loads_a_real_ir() {
        let Some(path) = std::env::var_os("WINDISSECT_GUI_IR") else {
            return;
        };
        let start = std::time::Instant::now();
        let summary = super::load(std::path::Path::new(&path)).unwrap();
        println!("loaded in {:?}", start.elapsed());
        for table in &summary.tables {
            println!("{:>9}  {}", table.rows.len(), table.title);
        }
    }
}

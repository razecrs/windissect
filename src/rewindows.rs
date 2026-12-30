//! The `ReWindows` form of an IR: small, deterministic text files, so git stores each new build
//! of a binary as a delta against the previous one, and a diff between two builds shows what
//! changed rather than what moved.
//!
//! A split directory holds:
//! - `meta.json`: the format version, the fields about the run rather than the binary
//!   (`tool`, `generated`, `analysis`), and how each top-level section is stored.
//! - `structure/`: what the binary is (symbols, types, vtables, signatures), with every
//!   address-like field taken out. It changes only when the binary's structure does.
//! - `layout/`: those address-like fields, by record and JSON pointer. They move in every
//!   build.
//! - `build/`: the proof graph (evidence, claims, proofs, conflicts...). Its records are
//!   observations at instruction addresses, named by them, so they are new in every build.
//!
//! A section that is a list of records becomes `<dir>/<section>/<bb>.jsonl`, one record per
//! line. A record's identity (the first of `IDENTITY` it has) picks its bucket `bb`, the
//! first byte of the identity's SHA-256, so a record lands in the same file in every build.
//! Lines are sorted by identity. Any other section becomes `<dir>/<section>.json`.
//!
//! `ReWindows` repos leave `build/` out of git: it is most of each build's delta and the
//! release asset already holds the full IR. `join` with `without_build` rebuilds the rest.
//!
//! `join` puts the pieces back. The result holds the same records as the input, each list
//! sorted by identity: a canonical order, which `diff` and the emitters do not depend on.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use anyhow::{Context, Result, bail};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

/// Version of this layout; bump when it changes.
const FORMAT: u64 = 1;
/// The field `join` reads a record's identity from; removed again on join.
const ID: &str = "@id";
/// Top-level fields about the run, not the binary; kept in `meta.json` only. `analysis`
/// says which builds can be compared with which.
const VOLATILE: &[&str] = &["tool", "generated", "analysis"];
/// Sections of observations at instruction addresses, stored whole in `build/`.
const PER_BUILD: &[&str] = &[
    "evidence",
    "claims",
    "claim_dependencies",
    "proofs",
    "conflicts",
    "recovery_jobs",
];
/// Fields that name a record, most specific first.
const IDENTITY: &[&str] = &[
    "id",
    "key",
    "name",
    "mangled",
    "qualified_name",
    "decorated",
    "symbol_ids",
];
/// Address-like fields, at any depth of any section.
const LAYOUT: &[&str] = &[
    "vaddr",
    "rva",
    "va",
    "address",
    "image_base",
    "image_size",
    "entry_point_rva",
];
const LAYOUT_SUFFIXES: &[&str] = &["_rva", "_va", "_vaddr", "_address"];
/// In the code sections a function's size changes with its code (which `body_hash` already
/// records), and its instruction stream and control-flow edges are addresses throughout.
/// These apply to a record's own fields only.
const CODE_SECTIONS: &[&str] = &["symbols", "functions"];
const CODE_LAYOUT: &[&str] = &["size", "procedure_size", "instructions", "cfg_edges"];
/// How deep `take_layout` looks; IR records nest a few levels, never this many.
const MAX_DEPTH: usize = 32;

fn is_layout(section: &str, field: &str, top_level: bool) -> bool {
    if LAYOUT.contains(&field) {
        return true;
    }
    if LAYOUT_SUFFIXES.iter().any(|s| field.ends_with(s)) {
        return true;
    }
    top_level && CODE_SECTIONS.contains(&section) && CODE_LAYOUT.contains(&field)
}

/// `value` with every object's keys in sorted order, whatever map type `serde_json` was built
/// with, so equal values serialize to equal bytes.
fn canonical(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let mut out = Map::new();
            for key in keys {
                out.insert(key.clone(), canonical(&map[key]));
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(canonical).collect()),
        other => other.clone(),
    }
}

fn sha256_hex(text: &str) -> String {
    use std::fmt::Write as _;
    let digest = Sha256::digest(text.as_bytes());
    let mut out = String::with_capacity(64);
    for byte in digest {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// A JSON pointer segment (RFC 6901): `~` and `/` escaped.
fn escape(segment: &str) -> String {
    segment.replace('~', "~0").replace('/', "~1")
}

fn unescape(segment: &str) -> String {
    segment.replace("~1", "/").replace("~0", "~")
}

/// Move every address-like field out of `value` into `out`, keyed by its JSON pointer.
fn take_layout(
    section: &str,
    value: &mut Value,
    pointer: &str,
    depth: usize,
    out: &mut Map<String, Value>,
) {
    if depth > MAX_DEPTH {
        return;
    }
    match value {
        Value::Object(map) => {
            let keys: Vec<String> = map.keys().cloned().collect();
            for key in keys {
                let path = format!("{pointer}/{}", escape(&key));
                if is_layout(section, &key, depth == 0) {
                    if let Some(moved) = map.remove(&key) {
                        out.insert(path, moved);
                    }
                    continue;
                }
                if let Some(child) = map.get_mut(&key) {
                    take_layout(section, child, &path, depth + 1, out);
                }
            }
        }
        Value::Array(items) => {
            for (index, child) in items.iter_mut().enumerate() {
                take_layout(
                    section,
                    child,
                    &format!("{pointer}/{index}"),
                    depth + 1,
                    out,
                );
            }
        }
        _ => {}
    }
}

/// Put a field taken by `take_layout` back at its pointer. The containers on the way exist:
/// `take_layout` removes object fields only, never a container that holds them.
fn put_layout(value: &mut Value, pointer: &str, field: Value) -> Result<()> {
    let segments: Vec<String> = pointer.split('/').skip(1).map(unescape).collect();
    let Some((last, parents)) = segments.split_last() else {
        bail!("layout pointer {pointer:?} names no field");
    };
    let mut at = value;
    for segment in parents {
        at = match at {
            Value::Object(map) => map
                .get_mut(segment)
                .with_context(|| format!("layout pointer {pointer:?}: no field {segment:?}"))?,
            Value::Array(items) => {
                let index: usize = segment.parse().with_context(|| {
                    format!("layout pointer {pointer:?}: {segment:?} is no index")
                })?;
                items
                    .get_mut(index)
                    .with_context(|| format!("layout pointer {pointer:?}: no item {index}"))?
            }
            _ => bail!("layout pointer {pointer:?}: {segment:?} is inside a plain value"),
        };
    }
    let Value::Object(map) = at else {
        bail!("layout pointer {pointer:?}: the field's parent is not an object");
    };
    map.insert(last.clone(), field);
    Ok(())
}

/// The name a record goes by: its first identity field that holds a non-empty string (or a
/// list starting with one), else a hash of its structure.
fn base_identity(record: &Map<String, Value>, structure_json: &str) -> String {
    for field in IDENTITY {
        let found = match record.get(*field) {
            Some(Value::String(s)) => Some(s.as_str()),
            Some(Value::Array(items)) => items.first().and_then(Value::as_str),
            _ => None,
        };
        if let Some(name) = found
            && !name.is_empty()
        {
            return name.to_string();
        }
    }
    format!("h:{}", &sha256_hex(structure_json)[..16])
}

fn bucket(identity: &str) -> String {
    sha256_hex(identity)[..2].to_string()
}

/// One record, split: its identity, its structure and its layout fields by pointer.
struct Piece {
    id: String,
    structure: Value,
    layout: Map<String, Value>,
}

/// Split a list of objects into pieces with unique identities. With `keep_layout`, address
/// fields stay in the structure (the per-build sections). Records sharing a name keep it in
/// sorted order of their structure, the second and later ones suffixed `#1`, `#2`...
fn split_records(section: &str, items: &[Value], keep_layout: bool) -> Vec<Piece> {
    let mut named: Vec<(String, String, Value, Map<String, Value>)> = Vec::new();
    for item in items {
        let Some(original) = item.as_object() else {
            continue; // `is_record_list` admitted only objects
        };
        let mut structure = item.clone();
        let mut layout = Map::new();
        if !keep_layout {
            take_layout(section, &mut structure, "", 0, &mut layout);
        }
        let structure = canonical(&structure);
        let structure_json = structure.to_string();
        let base = base_identity(original, &structure_json);
        named.push((base, structure_json, structure, layout));
    }
    named.sort_by(|a, b| (&a.0, &a.1).cmp(&(&b.0, &b.1)));
    let mut pieces = Vec::with_capacity(named.len());
    let mut previous: Option<String> = None;
    let mut occurrence = 0usize;
    for (base, _, structure, layout) in named {
        if previous.as_deref() == Some(base.as_str()) {
            occurrence += 1;
        } else {
            occurrence = 0;
        }
        let id = if occurrence == 0 {
            base.clone()
        } else {
            format!("{base}#{occurrence}")
        };
        previous = Some(base);
        pieces.push(Piece {
            id,
            structure,
            layout,
        });
    }
    pieces
}

fn is_record_list(value: &Value) -> bool {
    match value {
        Value::Array(items) => !items.is_empty() && items.iter().all(Value::is_object),
        _ => false,
    }
}

fn line(id: &str, fields: &Value) -> String {
    let mut map = fields.as_object().cloned().unwrap_or_default();
    map.insert(ID.to_string(), Value::String(id.to_string()));
    canonical(&Value::Object(map)).to_string()
}

fn write_text(path: &Path, text: &str) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).with_context(|| format!("create {}", parent.display()))?;
    }
    fs::write(path, text).with_context(|| format!("write {}", path.display()))
}

fn write_pretty(path: &Path, value: &Value) -> Result<()> {
    let mut text = serde_json::to_string_pretty(&canonical(value))?;
    text.push('\n');
    write_text(path, &text)
}

/// What a split wrote.
#[derive(Debug, Default)]
pub struct SplitReport {
    pub sections: usize,
    pub records: usize,
    pub files: usize,
    pub bytes: u64,
}

/// The directories `split` owns inside its output; replaced on every split.
const OWNED: &[&str] = &["structure", "layout", "build"];

fn write_buckets(
    out: &Path,
    kind: &str,
    section: &str,
    files: BTreeMap<String, Vec<(String, String)>>,
    report: &mut SplitReport,
) -> Result<()> {
    for (b, mut lines) in files {
        lines.sort();
        let mut text = String::new();
        for (_, l) in &lines {
            text.push_str(l);
            text.push('\n');
        }
        let path = out.join(kind).join(section).join(format!("{b}.jsonl"));
        report.bytes += text.len() as u64;
        report.files += 1;
        write_text(&path, &text)?;
    }
    Ok(())
}

/// Split `ir` into `out`. `meta.json`, `structure/`, `layout/` and `build/` in `out` are
/// replaced, so a record that disappeared from the binary leaves no stale line; anything
/// else in `out` (a README, headers) is left alone.
pub fn split(ir: &Value, out: &Path) -> Result<SplitReport> {
    let Some(top) = ir.as_object() else {
        bail!("an IR is a JSON object");
    };
    for owned in OWNED {
        let dir = out.join(owned);
        if dir.exists() {
            fs::remove_dir_all(&dir).with_context(|| format!("remove {}", dir.display()))?;
        }
    }
    let mut report = SplitReport::default();
    let mut sections = Map::new();
    let mut meta = Map::new();
    meta.insert("format".into(), Value::from(FORMAT));
    for (name, value) in top {
        if VOLATILE.contains(&name.as_str()) {
            meta.insert(name.clone(), value.clone());
            continue;
        }
        report.sections += 1;
        let per_build = PER_BUILD.contains(&name.as_str());
        let home = if per_build { "build" } else { "structure" };
        if is_record_list(value) {
            sections.insert(name.clone(), Value::from(format!("{home}:records")));
            let items = value.as_array().map_or(&[][..], Vec::as_slice);
            let pieces = split_records(name, items, per_build);
            report.records += pieces.len();
            let mut structure_files: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
            let mut layout_files: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
            for piece in &pieces {
                let b = bucket(&piece.id);
                structure_files
                    .entry(b.clone())
                    .or_default()
                    .push((piece.id.clone(), line(&piece.id, &piece.structure)));
                if !piece.layout.is_empty() {
                    layout_files.entry(b).or_default().push((
                        piece.id.clone(),
                        line(&piece.id, &Value::Object(piece.layout.clone())),
                    ));
                }
            }
            write_buckets(out, home, name, structure_files, &mut report)?;
            write_buckets(out, "layout", name, layout_files, &mut report)?;
        } else {
            sections.insert(name.clone(), Value::from(format!("{home}:value")));
            let mut structure = value.clone();
            let mut layout = Map::new();
            if !per_build {
                take_layout(name, &mut structure, "", 0, &mut layout);
            }
            write_pretty(&out.join(home).join(format!("{name}.json")), &structure)?;
            report.files += 1;
            if !layout.is_empty() {
                write_pretty(
                    &out.join("layout").join(format!("{name}.json")),
                    &Value::Object(layout),
                )?;
                report.files += 1;
            }
        }
    }
    meta.insert("sections".into(), Value::Object(sections));
    write_pretty(&out.join("meta.json"), &Value::Object(meta))?;
    report.files += 1;
    Ok(report)
}

fn read_json(path: &Path) -> Result<Value> {
    let text = fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    serde_json::from_str(&text).with_context(|| format!("parse {}", path.display()))
}

/// Every line of every `.jsonl` file in `dir`, by its `@id`. A missing directory is empty.
fn read_lines(dir: &Path) -> Result<BTreeMap<String, Value>> {
    let mut out = BTreeMap::new();
    if !dir.exists() {
        return Ok(out);
    }
    let mut paths: Vec<_> = fs::read_dir(dir)
        .with_context(|| format!("list {}", dir.display()))?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|e| e == "jsonl"))
        .collect();
    paths.sort();
    for path in paths {
        let text = fs::read_to_string(&path).with_context(|| format!("read {}", path.display()))?;
        for (n, raw) in text.lines().enumerate() {
            if raw.trim().is_empty() {
                continue;
            }
            let value: Value = serde_json::from_str(raw)
                .with_context(|| format!("{}:{}: not JSON", path.display(), n + 1))?;
            let Value::Object(mut map) = value else {
                bail!(
                    "{}:{}: a record line is a JSON object",
                    path.display(),
                    n + 1
                );
            };
            let Some(Value::String(id)) = map.remove(ID) else {
                bail!("{}:{}: the record has no {ID}", path.display(), n + 1);
            };
            if out.insert(id.clone(), Value::Object(map)).is_some() {
                bail!("{}:{}: {ID} {id:?} appears twice", path.display(), n + 1);
            }
        }
    }
    Ok(out)
}

fn restore(value: &mut Value, layout: Value, what: &str) -> Result<()> {
    let Value::Object(fields) = layout else {
        bail!("{what}: layout is not an object");
    };
    for (pointer, field) in fields {
        put_layout(value, &pointer, field).with_context(|| what.to_string())?;
    }
    Ok(())
}

/// Put a split directory back together as one IR.
/// Join `dir` back into one IR. A section stored in `build/` is required unless
/// `without_build`, which leaves the proof graph out when `build/` is absent.
pub fn join(dir: &Path, without_build: bool) -> Result<Value> {
    let meta = read_json(&dir.join("meta.json"))?;
    let format = meta.get("format").and_then(Value::as_u64).unwrap_or(0);
    if format != FORMAT {
        bail!(
            "{}: split format {format}, this windissect reads {FORMAT}",
            dir.display()
        );
    }
    let Some(sections) = meta.get("sections").and_then(Value::as_object) else {
        bail!("{}: meta.json lists no sections", dir.display());
    };
    let mut top = Map::new();
    for field in VOLATILE {
        if let Some(value) = meta.get(*field) {
            top.insert((*field).to_string(), value.clone());
        }
    }
    let layout_dir = dir.join("layout");
    let build_missing = !dir.join("build").is_dir();
    for (name, kind) in sections {
        let Some((home, shape)) = kind.as_str().and_then(|k| k.split_once(':')) else {
            bail!("{name}: unknown section kind {kind}");
        };
        if !OWNED.contains(&home) || home == "layout" {
            bail!("{name}: unknown section home {home:?}");
        }
        if home == "build" && build_missing {
            if without_build {
                continue;
            }
            bail!(
                "{}: build/ is missing, so {name} cannot be restored; pass --without-build to leave the proof graph out",
                dir.display()
            );
        }
        let value = match shape {
            "records" => {
                let mut records = read_lines(&dir.join(home).join(name))?;
                for (id, layout) in read_lines(&layout_dir.join(name))? {
                    let Some(record) = records.get_mut(&id) else {
                        bail!("{name}: layout for {id:?}, which has no structure line");
                    };
                    restore(record, layout, &format!("{name} {id:?}"))?;
                }
                Value::Array(records.into_values().collect())
            }
            "value" => {
                let mut value = read_json(&dir.join(home).join(format!("{name}.json")))?;
                let layout_path = layout_dir.join(format!("{name}.json"));
                if layout_path.exists() {
                    restore(&mut value, read_json(&layout_path)?, name)?;
                }
                value
            }
            other => bail!("{name}: unknown section shape {other:?}"),
        };
        top.insert(name.clone(), value);
    }
    Ok(canonical(&Value::Object(top)))
}

pub fn split_command(ir: &Path, out: &Path) -> Result<()> {
    let text = fs::read_to_string(ir).with_context(|| format!("read {}", ir.display()))?;
    let value: Value =
        serde_json::from_str(&text).with_context(|| format!("parse {}", ir.display()))?;
    drop(text);
    let report = split(&value, out)?;
    println!(
        "split {} into {}: {} sections, {} records, {} files ({} KB of records)",
        ir.display(),
        out.display(),
        report.sections,
        report.records,
        report.files,
        report.bytes / 1024
    );
    Ok(())
}

pub fn join_command(dir: &Path, out: &Path, without_build: bool) -> Result<()> {
    let value = join(dir, without_build)?;
    let text = serde_json::to_string(&value)?;
    fs::write(out, &text).with_context(|| format!("write {}", out.display()))?;
    println!(
        "joined {} into {} ({} KB)",
        dir.display(),
        out.display(),
        text.len() / 1024
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sample() -> Value {
        json!({
            "schema": 3,
            "tool": "windissect 1.5.0",
            "generated": "2026-11-29T22:00:00Z",
            "binary": {"file": "dxgi.dll", "pdb_guid": "AB", "image_base": 6_442_450_944_u64, "entry_point_rva": 4096},
            "symbols": [
                {"id": "CFoo::Bar", "mangled": "?Bar@CFoo@@QEAAXXZ", "rva": 8192, "vaddr": 6_442_459_136_u64, "size": 40, "kind": "method", "calls": ["CFoo::Baz"]},
                {"id": "CFoo::Baz", "rva": 4096, "size": 12, "kind": "method"},
                {"mangled": "dup", "rva": 1, "kind": "a"},
                {"mangled": "dup", "rva": 2, "kind": "b"},
                {"kind": "anonymous", "rva": 3}
            ],
            "types": [{"name": "CFoo", "size": 24, "fields": [{"name": "m", "offset": 8}],
                       "bases": [{"name": "CBase", "descriptor_rva": 1000}]}],
            "vtables": [{"name": "??_7CFoo@@6B@", "entries": [{"slot": 0, "target_rva": 8192, "name": "CFoo::Bar"}]}],
            "evidence": [{"id": "ev:member:CFoo:19729:8", "observation": {"text": "read at RVA 0x19729"}}],
            "empty": [],
            "semantic": {"facts": [1, 2]}
        })
    }

    /// `value` with every list of records sorted, as `join` orders them.
    fn records_sorted(value: &Value) -> Value {
        let mut value = canonical(value);
        if let Value::Object(top) = &mut value {
            for (_, section) in top.iter_mut() {
                if let Value::Array(items) = section
                    && items.iter().all(Value::is_object)
                {
                    items.sort_by_key(ToString::to_string);
                }
            }
        }
        value
    }

    fn temp_dir(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "windissect-rewindows-{name}-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    fn tree(root: &Path, kind: &str) -> BTreeMap<std::path::PathBuf, Vec<u8>> {
        let mut out = BTreeMap::new();
        let mut pending = vec![root.join(kind)];
        while let Some(dir) = pending.pop() {
            let Ok(entries) = fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    pending.push(path);
                } else {
                    let rel = path.strip_prefix(root).unwrap().to_path_buf();
                    out.insert(rel, fs::read(&path).unwrap());
                }
            }
        }
        out
    }

    #[test]
    fn join_gives_back_the_same_records() {
        let dir = temp_dir("roundtrip");
        let ir = sample();
        split(&ir, &dir).unwrap();
        let back = join(&dir, false).unwrap();
        assert_eq!(records_sorted(&back), records_sorted(&ir));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn addresses_live_in_layout_only() {
        let dir = temp_dir("layout");
        split(&sample(), &dir).unwrap();
        let mut structure = String::new();
        for bytes in tree(&dir, "structure").values() {
            structure.push_str(&String::from_utf8_lossy(bytes));
        }
        for field in [
            "\"rva\"",
            "\"vaddr\"",
            "descriptor_rva",
            "target_rva",
            "image_base",
            "entry_point_rva",
        ] {
            assert!(!structure.contains(field), "{field} is in structure/");
        }
        assert!(
            structure.contains("\"size\":24"),
            "a type's size is structure"
        );
        assert!(
            !structure.contains("\"size\":40"),
            "a function's size is layout"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn join_without_build_needs_asking() {
        let dir = temp_dir("nobuild");
        split(&sample(), &dir).unwrap();
        fs::remove_dir_all(dir.join("build")).unwrap();
        let err = join(&dir, false).unwrap_err().to_string();
        assert!(err.contains("--without-build"), "{err}");
        let back = join(&dir, true).unwrap();
        assert!(back.get("evidence").is_none());
        let mut expected = records_sorted(&sample());
        expected.as_object_mut().unwrap().remove("evidence");
        assert_eq!(records_sorted(&back), expected);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_proof_graph_goes_to_build() {
        let dir = temp_dir("build");
        split(&sample(), &dir).unwrap();
        let build = tree(&dir, "build");
        assert_eq!(build.len(), 1);
        let text = String::from_utf8_lossy(build.values().next().unwrap()).to_string();
        assert!(text.contains("ev:member:CFoo:19729:8"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn moved_addresses_leave_structure_unchanged() {
        let a = temp_dir("build-a");
        let b = temp_dir("build-b");
        let first = sample();
        let mut second = sample();
        // A new build: every address moves, and the run fields differ.
        second["generated"] = json!("2026-12-09T08:00:00Z");
        second["binary"]["image_base"] = json!(6_442_500_000_u64);
        for symbol in second["symbols"].as_array_mut().unwrap() {
            let rva = symbol["rva"].as_u64().unwrap();
            symbol["rva"] = json!(rva + 64);
        }
        second["vtables"][0]["entries"][0]["target_rva"] = json!(8256);
        second["types"][0]["bases"][0]["descriptor_rva"] = json!(1064);
        split(&first, &a).unwrap();
        split(&second, &b).unwrap();
        assert_eq!(tree(&a, "structure"), tree(&b, "structure"));
        assert_ne!(tree(&a, "layout"), tree(&b, "layout"));
        let _ = fs::remove_dir_all(&a);
        let _ = fs::remove_dir_all(&b);
    }

    #[test]
    fn records_sharing_a_name_stay_apart() {
        let pieces = split_records("symbols", sample()["symbols"].as_array().unwrap(), false);
        let ids: Vec<&str> = pieces.iter().map(|p| p.id.as_str()).collect();
        assert!(ids.contains(&"dup") && ids.contains(&"dup#1"));
        assert!(
            ids.iter().any(|id| id.starts_with("h:")),
            "a nameless record is named by its hash"
        );
    }

    #[test]
    fn a_second_split_replaces_the_first() {
        let dir = temp_dir("replace");
        split(&sample(), &dir).unwrap();
        let mut smaller = sample();
        smaller["symbols"] = json!([{"id": "Only", "rva": 1}]);
        split(&smaller, &dir).unwrap();
        let back = join(&dir, false).unwrap();
        assert_eq!(back["symbols"].as_array().unwrap().len(), 1);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn pointers_escape_slashes_and_tildes() {
        let mut value = json!({"a/b": {"c~d": {"rva": 5}}});
        let mut layout = Map::new();
        take_layout("x", &mut value, "", 0, &mut layout);
        assert_eq!(layout.keys().next().unwrap(), "/a~1b/c~0d/rva");
        restore(&mut value, Value::Object(layout), "test").unwrap();
        assert_eq!(value, json!({"a/b": {"c~d": {"rva": 5}}}));
    }
}

//! Where decoded instruction streams live while `extract` runs.
//!
//! `ram` keeps every function's instructions and CFG edges in memory until the
//! IR is written (the original behaviour). `disk` moves each stream to a spill
//! file as soon as it is decoded, so a Chromium-sized binary no longer needs
//! tens of GB of RAM. `hybrid` keeps streams in memory up to a budget and spills
//! only the rest. The written IR is byte-identical in every mode.
//!
//! A spilled stream is stored already rendered as the JSON the IR writer would
//! produce for it (pretty-printed, at its nesting depth in the IR), and is
//! written back verbatim, so spilling costs no re-parse when the IR is written.

use crate::model::{ControlFlowEdge, InstructionRecord};
use anyhow::{Context, Result};
use clap::ValueEnum;
use serde_json::value::RawValue;
use std::fs::File;
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

/// How many leading instructions a spilled function keeps in memory. Passes that
/// run before the IR is written only look at a function's first instructions
/// (the PDB callable proofs read two), so they see the same data in every mode.
pub const RESIDENT_HEAD: usize = 2;

/// Indentation of a function's `instructions` and `cfg_edges` values in the pretty
/// IR: database object, `functions` array, function object.
const STREAM_INDENT: &str = "      ";

/// Where `extract` keeps decoded instruction streams until the IR is written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub enum StreamMode {
    /// Keep every stream in memory (fastest; needs RAM for the whole binary).
    #[default]
    Ram,
    /// Spill every stream to a temporary file next to the output.
    Disk,
    /// Keep streams in memory up to a budget, spill the rest.
    Hybrid,
}

/// What happened to one decoded stream.
pub enum Placement {
    /// Still fully in memory.
    Kept,
    /// Cut to its head; the IR will not retain it, so it was not saved.
    Dropped,
    /// Cut to its head; the rendered stream is to be appended to the spill file.
    Spill {
        rendered: Vec<u8>,
        instructions_len: usize,
    },
}

/// A function's instruction stream that lives in the spill file.
#[derive(Debug, Clone)]
pub struct SpilledStream {
    store: Arc<SpillStore>,
    offset: u64,
    instructions_len: usize,
    cfg_edges_len: usize,
}

impl SpilledStream {
    /// Reads the stream back as the exact JSON values the IR writer emits for
    /// `instructions` and `cfg_edges`.
    pub fn rendered(&self) -> Result<(Box<RawValue>, Box<RawValue>)> {
        let mut buffer = vec![0; self.instructions_len + self.cfg_edges_len];
        {
            let mut file = self
                .store
                .reader
                .lock()
                .map_err(|_| anyhow::anyhow!("spill reader lock poisoned"))?;
            file.seek(SeekFrom::Start(self.offset))?;
            file.read_exact(&mut buffer)?;
        }
        let cfg_edges = String::from_utf8(buffer.split_off(self.instructions_len))?;
        let instructions = String::from_utf8(buffer)?;
        Ok((
            RawValue::from_string(instructions).context("spilled instructions")?,
            RawValue::from_string(cfg_edges).context("spilled CFG edges")?,
        ))
    }
}

/// The temporary file holding spilled streams; deleted when the last stream using it is dropped.
#[derive(Debug)]
struct SpillStore {
    path: PathBuf,
    reader: Mutex<File>,
}

impl Drop for SpillStore {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Decides, function by function, whether a decoded stream stays in memory or is spilled.
pub struct StreamPlan {
    mode: StreamMode,
    retain: bool,
    budget: u64,
    resident: AtomicU64,
    writer: Option<(Arc<SpillStore>, BufWriter<File>, u64)>,
    spill_path: PathBuf,
}

impl StreamPlan {
    /// A plan for writing `out`; the spill file, if one is needed, sits beside it.
    /// Without `retain` the streams are dropped before the IR is written anyway, so
    /// `disk` and `hybrid` drop them as soon as the passes that need them are done.
    pub fn new(mode: StreamMode, retain: bool, out: &Path) -> Self {
        let budget = match mode {
            StreamMode::Ram => u64::MAX,
            StreamMode::Hybrid if retain => hybrid_budget(),
            StreamMode::Disk | StreamMode::Hybrid => 0,
        };
        Self {
            mode,
            retain,
            budget,
            resident: AtomicU64::new(0),
            writer: None,
            spill_path: spill_path_for(out),
        }
    }

    /// Whether decoded streams may leave memory before the IR is written.
    pub fn moves_streams(&self) -> bool {
        self.mode != StreamMode::Ram
    }

    /// Keeps the stream in memory if the budget allows; otherwise renders it for the
    /// spill file (only if the IR retains it) and cuts it to its head. Safe to call
    /// from many decode threads at once; which streams stay is first come, first kept.
    pub fn place(
        &self,
        instructions: &mut Vec<InstructionRecord>,
        cfg_edges: &mut Vec<ControlFlowEdge>,
    ) -> Result<Placement> {
        if self.budget == u64::MAX {
            return Ok(Placement::Kept);
        }
        if self.budget > 0 {
            let cost = stream_bytes(instructions, cfg_edges);
            let fits = self
                .resident
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |resident| {
                    resident
                        .checked_add(cost)
                        .filter(|total| *total <= self.budget)
                })
                .is_ok();
            if fits {
                return Ok(Placement::Kept);
            }
        }
        let placement = if self.retain {
            let mut rendered = render(instructions)?;
            let instructions_len = rendered.len();
            rendered.extend(render(cfg_edges)?);
            Placement::Spill {
                rendered,
                instructions_len,
            }
        } else {
            Placement::Dropped
        };
        instructions.truncate(RESIDENT_HEAD);
        instructions.shrink_to_fit();
        cfg_edges.clear();
        cfg_edges.shrink_to_fit();
        Ok(placement)
    }

    /// Appends a rendered stream to the spill file, creating the file on first use.
    pub fn commit(&mut self, placement: Placement) -> Result<Option<SpilledStream>> {
        let Placement::Spill {
            rendered,
            instructions_len,
        } = placement
        else {
            return Ok(None);
        };
        if self.writer.is_none() {
            if let Some(parent) = self
                .spill_path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
            {
                std::fs::create_dir_all(parent)?;
            }
            let file = File::create(&self.spill_path)
                .with_context(|| format!("create spill file {}", self.spill_path.display()))?;
            let reader = match File::open(&self.spill_path) {
                Ok(reader) => reader,
                Err(error) => {
                    drop(file);
                    let _ = std::fs::remove_file(&self.spill_path);
                    return Err(error).with_context(|| {
                        format!("open spill file {} for reading", self.spill_path.display())
                    });
                }
            };
            let store = Arc::new(SpillStore {
                path: self.spill_path.clone(),
                reader: Mutex::new(reader),
            });
            self.writer = Some((store, BufWriter::with_capacity(1 << 20, file), 0));
        }
        let (store, writer, position) = self.writer.as_mut().expect("spill writer");
        writer.write_all(&rendered)?;
        let spilled = SpilledStream {
            store: Arc::clone(store),
            offset: *position,
            instructions_len,
            cfg_edges_len: rendered.len() - instructions_len,
        };
        *position += u64::try_from(rendered.len()).context("spill file offset overflow")?;
        Ok(Some(spilled))
    }

    /// Flushes the spill file so spilled streams can be read back.
    pub fn finish(&mut self) -> Result<()> {
        if let Some((_, writer, _)) = self.writer.as_mut() {
            writer.flush()?;
        }
        Ok(())
    }
}

/// Renders a value as the pretty IR writer would at a stream's nesting depth.
/// JSON strings never contain a raw newline, so every newline is a line break
/// that takes the extra indentation.
fn render<T: serde::Serialize + ?Sized>(value: &T) -> Result<Vec<u8>> {
    let flat = serde_json::to_vec_pretty(value)?;
    let mut rendered = Vec::with_capacity(flat.len() + flat.len() / 4);
    let mut start = 0;
    for (index, &byte) in flat.iter().enumerate() {
        if byte == b'\n' {
            rendered.extend_from_slice(&flat[start..=index]);
            rendered.extend_from_slice(STREAM_INDENT.as_bytes());
            start = index + 1;
        }
    }
    rendered.extend_from_slice(&flat[start..]);
    Ok(rendered)
}

fn spill_path_for(out: &Path) -> PathBuf {
    let pid = std::process::id();
    out.file_name().map_or_else(
        || out.with_extension(format!("{pid}.streams.tmp")),
        |name| {
            let mut file_name = name.to_os_string();
            file_name.push(format!(".{pid}.streams.tmp"));
            out.with_file_name(file_name)
        },
    )
}

/// Approximate heap footprint of one decoded stream.
fn stream_bytes(instructions: &[InstructionRecord], cfg_edges: &[ControlFlowEdge]) -> u64 {
    let records = instructions
        .iter()
        .map(|instruction| {
            std::mem::size_of::<InstructionRecord>()
                + instruction.bytes.capacity()
                + instruction.mnemonic.capacity()
                + instruction.text.capacity()
                + instruction.flow.capacity()
                + instruction.data_reference.as_ref().map_or(0, |data| {
                    data.section.capacity()
                        + data.bytes.capacity()
                        + data.size_source.as_ref().map_or(0, String::capacity)
                })
        })
        .sum::<usize>();
    let edges = cfg_edges
        .iter()
        .map(|edge| std::mem::size_of::<ControlFlowEdge>() + edge.kind.capacity())
        .sum::<usize>();
    u64::try_from(records.saturating_add(edges)).unwrap_or(u64::MAX)
}

/// Hybrid keeps streams in memory up to a quarter of the RAM free when extraction starts.
#[cfg(windows)]
fn hybrid_budget() -> u64 {
    const FALLBACK: u64 = 4 << 30;
    use windows_sys::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
    // SAFETY: MEMORYSTATUSEX is plain data; all-zero is a valid value.
    let mut status: MEMORYSTATUSEX = unsafe { std::mem::zeroed() };
    status.dwLength = u32::try_from(std::mem::size_of::<MEMORYSTATUSEX>()).unwrap_or(u32::MAX);
    // SAFETY: `status` is a properly sized MEMORYSTATUSEX with dwLength set.
    if unsafe { GlobalMemoryStatusEx(&raw mut status) } != 0 {
        return status.ullAvailPhys / 4;
    }
    FALLBACK
}

/// Hybrid keeps streams in memory up to a fixed 4 GiB budget on non-Windows platforms.
#[cfg(not(windows))]
const fn hybrid_budget() -> u64 {
    4 << 30
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds a small instruction for the spill round-trip tests.
    fn instruction(rva: u32) -> InstructionRecord {
        InstructionRecord {
            rva,
            length: 1,
            bytes: "90".into(),
            mnemonic: "nop".into(),
            text: "nop".into(),
            flow: "next".into(),
            branch_target_rva: None,
            memory_target_rva: None,
            data_reference: None,
        }
    }

    #[test]
    fn disk_spills_the_stream_and_keeps_only_its_head() {
        let out =
            std::env::temp_dir().join(format!("windissect-stream-{}.json", std::process::id()));
        let mut plan = StreamPlan::new(StreamMode::Disk, true, &out);
        let path = plan.spill_path.clone();
        let mut instructions = (0..5)
            .map(|rva| instruction(0x1000 + rva))
            .collect::<Vec<_>>();
        let mut edges = vec![ControlFlowEdge {
            from_rva: 0x1000,
            to_rva: 0x1004,
            kind: "jump".into(),
        }];
        let expected = (render(&instructions).unwrap(), render(&edges).unwrap());
        let placement = plan.place(&mut instructions, &mut edges).unwrap();
        let spilled = plan.commit(placement).unwrap().unwrap();
        plan.finish().unwrap();

        assert_eq!(instructions.len(), RESIDENT_HEAD);
        assert!(edges.is_empty());
        let (back, back_edges) = spilled.rendered().unwrap();
        assert_eq!(back.get().as_bytes(), expected.0);
        assert_eq!(back_edges.get().as_bytes(), expected.1);
        assert!(back.get().contains("\n        {\n          \"rva\": 4096,"));

        assert!(path.exists());
        drop(plan);
        drop(spilled);
        assert!(!path.exists(), "the spill file goes with its last stream");
    }

    #[test]
    fn ram_keeps_everything_and_disk_without_retention_writes_nothing() {
        let out =
            std::env::temp_dir().join(format!("windissect-stream-ram-{}.json", std::process::id()));
        let mut instructions = (0..5).map(instruction).collect::<Vec<_>>();
        let mut edges = Vec::new();
        let ram = StreamPlan::new(StreamMode::Ram, true, &out);
        assert!(matches!(
            ram.place(&mut instructions, &mut edges).unwrap(),
            Placement::Kept
        ));
        assert_eq!(instructions.len(), 5);

        let disk = StreamPlan::new(StreamMode::Disk, false, &out);
        let disk_spill = disk.spill_path.clone();
        assert!(matches!(
            disk.place(&mut instructions, &mut edges).unwrap(),
            Placement::Dropped
        ));
        assert_eq!(instructions.len(), RESIDENT_HEAD);
        assert!(!disk_spill.exists());

        let mut hybrid_drop_inst = (0..5).map(instruction).collect::<Vec<_>>();
        let hybrid_drop = StreamPlan::new(StreamMode::Hybrid, false, &out);
        let hybrid_spill = hybrid_drop.spill_path.clone();
        assert!(matches!(
            hybrid_drop
                .place(&mut hybrid_drop_inst, &mut edges)
                .unwrap(),
            Placement::Dropped
        ));
        assert_eq!(hybrid_drop_inst.len(), RESIDENT_HEAD);
        assert!(!hybrid_spill.exists());
    }

    #[test]
    fn multiple_streams_and_escaped_newlines_round_trip_with_exact_ir_parity() {
        use crate::model::{Database, FunctionAnalysis};

        let out = std::env::temp_dir().join(format!(
            "windissect-stream-multi-{}.json",
            std::process::id()
        ));
        let mut plan = StreamPlan::new(StreamMode::Disk, true, &out);
        let path = plan.spill_path.clone();

        let mut first_ins = (0..4)
            .map(|rva| instruction(0x1000 + rva))
            .collect::<Vec<_>>();
        first_ins[0].text = "db \"a\\nb\nc\"".into();
        let mut first_edges = vec![ControlFlowEdge {
            from_rva: 0x1000,
            to_rva: 0x1003,
            kind: "fallthrough".into(),
        }];

        let mut second_ins = vec![instruction(0x2000)];
        let mut second_edges = Vec::new();

        let expected = Database {
            functions: vec![
                FunctionAnalysis {
                    rva: 0x1000,
                    size: 4,
                    symbol_ids: vec!["f1".into()],
                    instructions: first_ins.clone(),
                    cfg_edges: first_edges.clone(),
                    spilled: None,
                },
                FunctionAnalysis {
                    rva: 0x2000,
                    size: 1,
                    symbol_ids: vec!["f2".into()],
                    instructions: second_ins.clone(),
                    cfg_edges: second_edges.clone(),
                    spilled: None,
                },
            ],
            ..Database::default()
        };

        let p1 = plan.place(&mut first_ins, &mut first_edges).unwrap();
        let s1 = plan.commit(p1).unwrap().unwrap();
        let p2 = plan.place(&mut second_ins, &mut second_edges).unwrap();
        let s2 = plan.commit(p2).unwrap().unwrap();
        plan.finish().unwrap();
        drop(plan);

        let actual = Database {
            functions: vec![
                FunctionAnalysis {
                    rva: 0x1000,
                    size: 4,
                    symbol_ids: vec!["f1".into()],
                    instructions: first_ins,
                    cfg_edges: first_edges,
                    spilled: Some(s1),
                },
                FunctionAnalysis {
                    rva: 0x2000,
                    size: 1,
                    symbol_ids: vec!["f2".into()],
                    instructions: second_ins,
                    cfg_edges: second_edges,
                    spilled: Some(s2),
                },
            ],
            ..Database::default()
        };

        let expected_json = serde_json::to_string_pretty(&expected).unwrap();
        let actual_json = serde_json::to_string_pretty(&actual).unwrap();
        assert_eq!(actual_json, expected_json);

        drop(actual);
        assert!(!path.exists());
    }

    #[test]
    fn hybrid_keeps_until_budget_then_spills() {
        let out = std::env::temp_dir().join(format!(
            "windissect-stream-hybrid-{}.json",
            std::process::id()
        ));
        let mut ins = (0..3).map(instruction).collect::<Vec<_>>();
        let mut edges = Vec::new();
        let cost = stream_bytes(&ins, &edges);

        let mut plan = StreamPlan::new(StreamMode::Hybrid, true, &out);
        let path = plan.spill_path.clone();
        plan.budget = cost;

        assert!(matches!(
            plan.place(&mut ins, &mut edges).unwrap(),
            Placement::Kept
        ));
        assert_eq!(ins.len(), 3);

        let mut overflow = (0..3).map(|i| instruction(0x2000 + i)).collect::<Vec<_>>();
        let mut overflow_edges = Vec::new();
        let placement = plan.place(&mut overflow, &mut overflow_edges).unwrap();
        assert!(matches!(placement, Placement::Spill { .. }));
        assert_eq!(overflow.len(), RESIDENT_HEAD);
        let spilled = plan.commit(placement).unwrap().unwrap();
        plan.finish().unwrap();
        drop(plan);
        assert!(path.exists());
        drop(spilled);
        assert!(!path.exists());
    }

    #[test]
    fn spill_paths_do_not_collide_across_extensions() {
        let a = spill_path_for(Path::new("out/symbols.json"));
        let b = spill_path_for(Path::new("out/symbols.ir"));
        assert_ne!(a, b);
    }
}

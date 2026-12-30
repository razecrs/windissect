//! Windissect: target-independent Windows PE/PDB dissection pipeline.

mod archive;
mod asar;
mod cli_schema;
mod decompile;
mod demangle;
mod descent;
mod diff;
mod docs;
mod electron;
mod electron_js;
mod emit;
mod emit_asm;
mod emit_evidence;
mod emit_rust;
mod emit_syms;
mod emit_winrt;
mod enrich;
mod evidencepack;
mod extract;
mod file_access;
mod hex;
mod history;
mod layoutinfer;
mod model;
mod oracle;
mod pdbsym;
mod pdbtype;
mod pgressive;
mod prefix_base;
mod prove_member_call;
mod recovery_plan;
mod refine;
mod reflection;
mod rewindows;
mod rtti;
mod scorecard;
mod selfupdate;
mod semantic;
mod semantic_emit;
mod semantic_probe;
mod semantic_score;
mod semantic_validate;
mod settings;
mod stream;
mod strings;
mod syscalls;
mod typeparse;
mod verify;
mod winmd;

use anyhow::Result;
use clap::{Args, Parser, Subcommand};
use model::{
    ANALYSIS_REVISION, Capability, CapabilityStatus, Database, Provenance, SCHEMA_VERSION,
};
use std::collections::BTreeMap;
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::time::Instant;

#[derive(Parser)]
#[command(
    version,
    about = "Dissect Windows PE binaries and matching PDBs into trustworthy IR and bindings"
)]
struct Cli {
    /// Relaunch the interactive TUI with administrator rights.
    #[arg(long, global = true)]
    elevate: bool,
    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Convert machine code to candidate C-like pseudocode using an installed decompiler.
    Decompile {
        binary: PathBuf,
        #[arg(short, long, default_value = "pseudocode.c")]
        out: PathBuf,
        /// Explicit IDA text-mode executable; otherwise auto-detected.
        #[arg(long)]
        ida: Option<PathBuf>,
        /// Decompile only the function at this RVA (decimal or 0x-prefixed).
        #[arg(long, value_parser = parse_rva)]
        rva: Option<u32>,
        /// Function selection: target code is the default; all includes compiler/runtime helpers.
        #[arg(long, value_enum, default_value = "target")]
        scope: decompile::DecompileScope,
    },
    /// Produce a complete browsable analysis workspace in one command.
    Analyze {
        /// PE binary to analyze.
        binary: PathBuf,
        /// Optional matching PDB.
        #[arg(long)]
        pdb: Option<PathBuf>,
        /// Workspace output directory.
        #[arg(short, long)]
        out: Option<PathBuf>,
    },
    /// Search printable ASCII and UTF-16LE strings in a binary.
    Strings(StringsArgs),
    /// Extract exports + PDB internals, demangle + structure, write the IR.
    Extract {
        dll: PathBuf,
        #[arg(short, long, default_value = "ir/symbols.json")]
        out: PathBuf,
        /// PDB for internal names; used if present.
        #[arg(long)]
        pdb: Option<PathBuf>,
        /// Exhaustively inventory PE/PDB observations before promotion.
        #[arg(long)]
        pgressive: bool,
        /// Retain decoded instructions and CFG edges for interactive navigation.
        #[arg(long)]
        retain_instructions: bool,
        /// Where decoded instruction streams wait until the IR is written: `ram` (default),
        /// `disk` (a temporary spill file beside the output) or `hybrid` (memory up to a
        /// quarter of free RAM, then disk). The IR is identical in every mode.
        #[arg(long, value_enum, default_value_t = stream::StreamMode::Ram)]
        stream: stream::StreamMode,
    },
    /// Exhaustively collect PE/PDB observations and write a resumable inventory.
    Pgressive {
        dll: PathBuf,
        #[arg(long)]
        pdb: Option<PathBuf>,
        #[arg(short, long, default_value = "pgressive")]
        out: PathBuf,
        /// Reuse an existing IR instead of re-running extraction.
        #[arg(long)]
        ir: Option<PathBuf>,
    },
    /// Extract `WinRT` type metadata from a .winmd into the IR.
    Winmd {
        /// Path to the .winmd file.
        winmd: PathBuf,
        #[arg(short, long, default_value = "ir/winmd.json")]
        out: PathBuf,
    },
    /// Extract Electron app metadata, .asar archives, loader index.js shape, APIs, and IPC channels.
    Electron(ElectronArgs),
    /// Build a module dependency graph from a set of IR databases.
    Deps {
        /// IR files, or directories containing them.
        #[arg(required = true)]
        ir: Vec<PathBuf>,
        #[arg(short, long)]
        out: Option<PathBuf>,
        /// Descend into subdirectories.
        #[arg(short, long)]
        recursive: bool,
    },
    /// Report where each binary's PDB lives on a symbol server.
    Symbols {
        /// Binaries, or directories of them.
        #[arg(required = true)]
        files: Vec<PathBuf>,
        /// Symbol server to report URLs for (default: the first of the configured
        /// `symbol_servers`, see `windissect settings`).
        #[arg(long)]
        server: Option<String>,
        /// Emit JSON instead of a table.
        #[arg(long)]
        json: bool,
    },
    /// Build a corpus manifest from directories of binaries.
    Manifest {
        #[arg(required = true)]
        paths: Vec<PathBuf>,
        /// Tag every target with an area name.
        #[arg(long, default_value = "")]
        area: String,
        #[arg(short, long)]
        recursive: bool,
        #[arg(short, long)]
        out: Option<PathBuf>,
    },
    /// Summarise an archive history tree: every module, every build.
    Catalog {
        #[arg(default_value = "history")]
        history: PathBuf,
        #[arg(short, long)]
        out: Option<PathBuf>,
    },
    /// Emit a reconstructed C++ header for a single class.
    EmitCpp {
        /// e.g. `DirectUI::Element`
        qualified: String,
        #[arg(short, long, default_value = "ir/symbols.json")]
        ir: PathBuf,
    },
    /// Emit C++ header files for all classes into headers/.
    EmitHeaders {
        #[arg(short, long, default_value = "headers")]
        out: PathBuf,
        #[arg(short, long, default_value = "ir/symbols.json")]
        ir: PathBuf,
    },
    /// Emit buildable Rust FFI crate into rust/.
    EmitRust {
        #[arg(short, long, default_value = "rust")]
        out: PathBuf,
        #[arg(short, long, default_value = "ir/symbols.json")]
        ir: PathBuf,
    },
    /// Emit a plain C23 symbol table (mangled name -> RVA) for runtime resolution.
    EmitSyms {
        #[arg(short, long, default_value = "syms")]
        out: PathBuf,
        #[arg(short, long, default_value = "ir/symbols.json")]
        ir: PathBuf,
        /// Symbol table stem name (defaults to the IR filename stem).
        #[arg(long)]
        name: Option<String>,
        /// PE image base for RVA math (verified against the binary).
        #[arg(long)]
        base: Option<u64>,
    },
    /// Prove `this`-member interface calls (member offset + vtable slot) from
    /// the canonical instruction IR and emit them as a build-pinned C header.
    ProveMemberCall {
        #[arg(short, long, default_value = "proofs")]
        out: PathBuf,
        #[arg(long)]
        ir: PathBuf,
        /// `NAME=MANGLED_INSTANCE_METHOD`, repeatable.
        #[arg(long, required = true)]
        want: Vec<String>,
        /// Header stem: writes <name>_proofs.h and <name>_proofs.json.
        #[arg(long, default_value = "member")]
        name: String,
    },
    /// Emit a C header of `WinRT` IIDs and vtable slots from winmd IR.
    EmitWinrt {
        #[arg(short, long, default_value = "winrt")]
        out: PathBuf,
        /// IR databases written by `windissect winmd`.
        #[arg(long, required = true)]
        ir: Vec<PathBuf>,
        /// Qualified interface names to emit, e.g. Windows.UI.Xaml.IUIElement.
        #[arg(long, required = true)]
        want: Vec<String>,
        /// Header stem: writes <name>_winrt.h.
        #[arg(long, default_value = "winrt")]
        name: String,
    },
    /// Emit strict verified claims separately from evidence-only candidates.
    EmitEvidence {
        #[arg(short, long, default_value = "evidence")]
        out: PathBuf,
        #[arg(short, long, default_value = "ir/symbols.json")]
        ir: PathBuf,
    },
    /// Emit annotated native-syntax assembly from canonical instruction IR.
    EmitAsm {
        #[arg(short, long, default_value = "disassembly.asm")]
        out: PathBuf,
        #[arg(short, long, default_value = "ir/symbols.json")]
        ir: PathBuf,
    },
    /// List the classes in the IR by member count.
    Classes {
        #[arg(short, long, default_value = "ir/symbols.json")]
        ir: PathBuf,
    },
    /// Validate the IR against the invariants every binary's IR must hold.
    Verify {
        #[arg(short, long, default_value = "ir/symbols.json")]
        ir: PathBuf,
    },
    /// Generate codebase and API markdown documentation (like Doxygen).
    Doc {
        #[arg(short, long, default_value = "docs")]
        out: PathBuf,
        #[arg(short, long, default_value = "ir/symbols.json")]
        ir: PathBuf,
    },
    /// Compare two IR databases and report Windows build changes.
    Diff {
        old: PathBuf,
        new: PathBuf,
        /// JSON report path. Prints JSON to stdout when omitted.
        #[arg(long)]
        json_out: Option<PathBuf>,
        /// Optional human-readable Markdown report path.
        #[arg(long)]
        markdown_out: Option<PathBuf>,
    },
    /// Store an IR in the per-target build archive and diff it from the previous build.
    RecordBuild {
        ir: PathBuf,
        #[arg(long, default_value = "history")]
        history: PathBuf,
    },
    /// `ReWindows` storage: split an IR into small deterministic files (git stores a new build
    /// as a delta, and a diff shows what changed, not what moved), or join them back.
    Rewindows {
        #[command(subcommand)]
        action: RewindowsAction,
    },
    /// Validate a manual evidence corpus used to gate an automated rule.
    ValidateEvidencePack { pack: PathBuf },
    /// List an IR's system call tables; with --stubs, verify each number against ntdll/win32u.
    Syscalls {
        #[arg(short, long)]
        ir: PathBuf,
        /// User-mode stub images (ntdll.dll, win32u.dll) whose `Nt*` exports name the numbers.
        #[arg(long)]
        stubs: Vec<PathBuf>,
        /// Where to write the verified IR (default: over --ir).
        #[arg(short, long)]
        out: Option<PathBuf>,
    },
    /// Show or change the settings the CLI, TUI, GUI and fleet share (a JSON file you can
    /// also edit by hand).
    Settings {
        #[command(subcommand)]
        action: Option<SettingsAction>,
    },
    /// Install the latest Windissect release (or `--version`) over this installation.
    Update {
        /// Install this release instead of the latest, e.g. 1.5.0.
        #[arg(long)]
        version: Option<String>,
        /// Only report whether a newer release exists.
        #[arg(long)]
        check: bool,
        /// Install a release older than 1.5.0 (which has no `update`) without asking.
        #[arg(long)]
        yes: bool,
    },
    /// Install an older Windissect release: the one before this, or the version given.
    Rollback {
        /// Release to install, e.g. 1.0.1.
        version: Option<String>,
        /// List the published releases instead of installing one.
        #[arg(long)]
        list: bool,
        /// Install a release older than 1.5.0 (which has no `update`) without asking.
        #[arg(long)]
        yes: bool,
    },
    /// Import normalized IDA/r2 observations into an IR proof graph.
    ImportOracle {
        ir: PathBuf,
        oracle: PathBuf,
        #[arg(short, long)]
        out: PathBuf,
    },
    /// Compare generated declarations with a reference corpus without trusting it as proof.
    Refine(RefineArgs),
    /// Score verified semantic facts against an exact-build owned oracle.
    ScoreSemantic {
        #[arg(short, long)]
        ir: PathBuf,
        #[arg(long)]
        oracle: PathBuf,
        #[arg(long, default_value_t = 0.999)]
        precision_threshold: f64,
        #[arg(short, long)]
        out: Option<PathBuf>,
    },
    /// Report how much of each analyzed binary is proven: claims, vtable
    /// slots, types, classes, enums and open conflicts, plus a corpus total.
    Scorecard {
        /// IR files, workspace directories (their `ir/`), or directories of IR files.
        #[arg(required = true)]
        inputs: Vec<PathBuf>,
        /// Write the full scorecard as JSON, for comparing releases.
        #[arg(long)]
        json_out: Option<PathBuf>,
        /// Write the scorecard as Markdown.
        #[arg(long)]
        markdown_out: Option<PathBuf>,
    },
    /// Describe every command and argument as JSON, for front ends (the GUI and TUI build
    /// their forms from it).
    Commands {
        /// Emit JSON (the only format; accepted for symmetry with other commands).
        #[arg(long)]
        json: bool,
    },
    #[command(hide = true)]
    SemanticProbeHelper {
        #[arg(long)]
        binary: PathBuf,
        #[arg(long)]
        manifest: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
}

#[derive(Args)]
struct ElectronArgs {
    /// Path to an Electron app directory, executable, .asar archive, or loader index.js.
    target: PathBuf,
    #[arg(short, long, default_value = "ir/electron.json")]
    out: PathBuf,
    /// Optional directory to unpack discovered .asar archives and loaders into.
    #[arg(long)]
    unpack: Option<PathBuf>,
}

#[derive(Args)]
struct StringsArgs {
    /// Binary file to scan.
    binary: PathBuf,
    /// Optional substring filter.
    query: Option<String>,
    /// Minimum number of characters in a result.
    #[arg(short = 'n', long, default_value_t = 4)]
    min_length: usize,
    /// Encoding to scan.
    #[arg(short, long, value_enum, default_value_t = strings::StringEncoding::All)]
    encoding: strings::StringEncoding,
    /// Match the query with exact case.
    #[arg(long)]
    case_sensitive: bool,
    /// Emit JSON records.
    #[arg(long)]
    json: bool,
    /// Maximum results; zero means unlimited.
    #[arg(short, long, default_value_t = 200)]
    limit: usize,
}

#[derive(Args)]
struct RefineArgs {
    #[arg(short, long, default_value = "ir/symbols.json")]
    ir: PathBuf,
    /// Directory containing reference .h/.hpp files.
    #[arg(long)]
    reference: Option<PathBuf>,
    /// Build a proof-gated semantic class/interface/enum projection.
    #[arg(long = "semantic")]
    semantic_mode: bool,
    /// Exact PE input required by --semantic.
    #[arg(long)]
    binary: Option<PathBuf>,
    /// Matching PDB for future semantic passes; identity remains anchored by the IR.
    #[arg(long)]
    pdb: Option<PathBuf>,
    /// Separate verified/candidate semantic output root.
    #[arg(long, default_value = "semantic")]
    semantic_out: PathBuf,
    /// Explicit exact-build proof-gated runtime probe manifest. Windissect
    /// never executes discovered functions automatically.
    #[arg(long)]
    probe_manifest: Option<PathBuf>,
    /// Optional exact-build manual layout evidence corpus.
    #[arg(long)]
    manual_layout: Option<PathBuf>,
    #[arg(short, long, default_value = "refinement/report.json")]
    out: PathBuf,
    /// Optional refined IR containing generic rule recoveries.
    #[arg(long)]
    out_ir: Option<PathBuf>,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let Some(command) = cli.cmd else {
        #[cfg(windows)]
        if cli.elevate && !is_elevated() {
            return request_elevated_tui();
        }
        // Ignoring the flag here used to launch an unprivileged TUI that the
        // user had asked to be privileged.
        #[cfg(not(windows))]
        anyhow::ensure!(
            !cli.elevate,
            "--elevate uses the Windows UAC prompt and does nothing on this platform; \
             run `sudo windissect` instead if the TUI needs root"
        );
        return launch_tui();
    };
    // Machine-read output (commands, settings schema) stays free of the update notice.
    if !matches!(
        command,
        Cmd::Update { .. } | Cmd::Rollback { .. } | Cmd::Commands { .. }
    ) {
        selfupdate::startup_notice();
    }
    dispatch(command)
}

// One arm per subcommand; splitting the match would only scatter it.
#[allow(clippy::too_many_lines)]
fn dispatch(command: Cmd) -> Result<()> {
    match command {
        Cmd::Decompile {
            binary,
            out,
            ida,
            rva,
            scope,
        } => decompile::command(&binary, &out, ida.as_deref(), rva, scope),
        Cmd::Analyze { binary, pdb, out } => {
            analyze_command(&binary, pdb.as_deref(), out.as_deref())
        }
        Cmd::Strings(args) => strings::search_command(
            &args.binary,
            args.query.as_deref(),
            args.min_length,
            args.encoding,
            args.case_sensitive,
            args.json,
            args.limit,
        ),
        Cmd::Extract {
            dll,
            out,
            pdb,
            pgressive,
            retain_instructions,
            stream,
        } => {
            if pgressive {
                pgressive::run(&dll, pdb.as_deref(), &out, None, stream)
            } else {
                extract_streamed(&dll, &out, pdb.as_deref(), retain_instructions, stream)
            }
        }
        Cmd::Pgressive { dll, pdb, out, ir } => pgressive::run(
            &dll,
            pdb.as_deref(),
            &out,
            ir.as_deref(),
            stream::StreamMode::Ram,
        ),
        Cmd::EmitCpp { qualified, ir } => emit_cpp(&qualified, &ir),
        Cmd::EmitHeaders { out, ir } => emit_headers_command(&ir, &out),
        Cmd::EmitRust { out, ir } => emit_rust_command(&ir, &out),
        Cmd::EmitSyms {
            out,
            ir,
            name,
            base,
        } => emit_syms_command(&ir, &out, name, base),
        Cmd::EmitWinrt {
            out,
            ir,
            want,
            name,
        } => emit_winrt_command(&ir, &want, &name, &out),
        Cmd::ProveMemberCall {
            out,
            ir,
            want,
            name,
        } => prove_member_call::emit(&load_ir(&ir)?, &want, &name, &out),
        Cmd::EmitEvidence { out, ir } => emit_evidence_command(&ir, &out),
        Cmd::EmitAsm { out, ir } => emit_asm_command(&ir, &out),
        Cmd::Winmd { winmd: path, out } => winmd::winmd_command(&path, &out),
        Cmd::Electron(args) => {
            electron::electron_command(&args.target, &args.out, args.unpack.as_deref())
        }
        Cmd::Deps { ir, out, recursive } => archive::deps_command(&ir, out.as_deref(), recursive),
        Cmd::Symbols {
            files,
            server,
            json,
        } => {
            let server = server.unwrap_or_else(|| {
                settings::Settings::load_or_default()
                    .symbol_servers()
                    .remove(0)
            });
            archive::symbols_command(&files, &server, json)
        }
        Cmd::Manifest {
            paths,
            area,
            recursive,
            out,
        } => archive::manifest_command(&paths, &area, recursive, out.as_deref()),
        Cmd::Catalog { history, out } => archive::catalog_command(&history, out.as_deref()),
        Cmd::Classes { ir } => list_classes(&ir),
        Cmd::Verify { ir } => verify_command(&ir),
        Cmd::Doc { out, ir } => doc_command(&ir, &out),
        Cmd::Diff {
            old,
            new,
            json_out,
            markdown_out,
        } => diff_command(&old, &new, json_out.as_deref(), markdown_out.as_deref()),
        Cmd::RecordBuild { ir, history: root } => record_build_command(&ir, &root),
        Cmd::Rewindows { action } => match action {
            RewindowsAction::Split { ir, out } => rewindows::split_command(&ir, &out),
            RewindowsAction::Join {
                dir,
                out,
                without_build,
            } => rewindows::join_command(&dir, &out, without_build),
        },
        Cmd::ValidateEvidencePack { pack } => validate_pack_command(&pack),
        Cmd::Syscalls { ir, stubs, out } => syscalls::command(&ir, &stubs, out.as_deref()),
        Cmd::Settings { action } => {
            settings_command(action.unwrap_or(SettingsAction::Show { json: false }))
        }
        Cmd::Update {
            version,
            check,
            yes,
        } => selfupdate::update_command(version.as_deref(), check, yes),
        Cmd::Rollback { version, list, yes } => {
            selfupdate::rollback_command(version.as_deref(), list, yes)
        }
        Cmd::ImportOracle {
            ir,
            oracle: input,
            out,
        } => import_oracle_command(&ir, &input, &out),
        Cmd::Refine(args) => refine_command(&args),
        Cmd::SemanticProbeHelper {
            binary,
            manifest,
            out,
        } => semantic_probe::helper(&binary, &manifest, &out),
        Cmd::ScoreSemantic {
            ir,
            oracle,
            precision_threshold,
            out,
        } => score_semantic_command(&ir, &oracle, precision_threshold, out.as_deref()),
        Cmd::Scorecard {
            inputs,
            json_out,
            markdown_out,
        } => scorecard_command(&inputs, json_out.as_deref(), markdown_out.as_deref()),
        Cmd::Commands { json: _ } => {
            use clap::CommandFactory;
            let schema = cli_schema::schema(&Cli::command());
            println!("{}", serde_json::to_string_pretty(&schema)?);
            Ok(())
        }
    }
}

fn analyze_command(binary: &Path, pdb: Option<&Path>, out: Option<&Path>) -> Result<()> {
    let stem = binary
        .file_stem()
        .and_then(|value| value.to_str())
        .filter(|value| !value.is_empty())
        .unwrap_or("binary");
    let default_root = PathBuf::from("windissect-work").join(stem);
    let requested_root = out.unwrap_or(&default_root);
    let root = if requested_root.is_absolute() {
        requested_root.to_path_buf()
    } else {
        std::env::current_dir()?.join(requested_root)
    };
    std::fs::create_dir_all(&root)?;

    let ir = root.join("ir.json");
    extract_to(binary, &ir, pdb, true)?;
    strings::write_inventory(binary, &root.join("strings.json"))?;
    emit_asm_command(&ir, &root.join("disassembly.asm"))?;
    emit_headers_command(&ir, &root.join("headers"))?;
    emit_rust_command(&ir, &root.join("rust"))?;
    emit_evidence_command(&ir, &root.join("evidence"))?;
    doc_command(&ir, &root.join("docs"))?;
    let pseudocode = root.join("pseudocode.c");
    if decompile::find_ida().is_some() {
        decompile::command(
            binary,
            &pseudocode,
            None,
            None,
            decompile::DecompileScope::Target,
        )?;
    } else {
        println!("candidate pseudocode: skipped (IDA/Hex-Rays not detected)");
    }
    anyhow::ensure!(
        verify::run(&load_ir(&ir)?),
        "generated IR failed verification"
    );

    println!("workspace ready: {}", root.display());
    println!("  IR:          {}", ir.display());
    println!("  strings:     {}", root.join("strings.json").display());
    println!("  assembly:    {}", root.join("disassembly.asm").display());
    println!("  C/C++:       {}", root.join("headers").display());
    println!("  Rust:        {}", root.join("rust").display());
    println!("  evidence:    {}", root.join("evidence").display());
    println!("  docs:        {}", root.join("docs").display());
    if pseudocode.exists() {
        println!("  pseudocode:  {} (candidate)", pseudocode.display());
    }
    Ok(())
}

#[cfg(windows)]
fn is_elevated() -> bool {
    unsafe { windows_sys::Win32::UI::Shell::IsUserAnAdmin() != 0 }
}

#[cfg(windows)]
fn request_elevated_tui() -> Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    let executable = std::env::current_exe()?;
    let directory = std::env::current_dir()?;
    let wide = |value: &std::ffi::OsStr| {
        value
            .encode_wide()
            .chain(std::iter::once(0))
            .collect::<Vec<_>>()
    };
    let operation = wide(std::ffi::OsStr::new("runas"));
    let executable = wide(executable.as_os_str());
    let directory = wide(directory.as_os_str());
    println!("requesting administrator access for the Windissect TUI…");
    let result = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            operation.as_ptr(),
            executable.as_ptr(),
            std::ptr::null(),
            directory.as_ptr(),
            SW_SHOWNORMAL,
        )
    };
    anyhow::ensure!(
        result as usize > 32,
        "administrator elevation was cancelled or failed (ShellExecute code {})",
        result as usize
    );
    Ok(())
}

fn parse_rva(value: &str) -> std::result::Result<u32, String> {
    let value = value.trim();
    let parsed = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
        .map_or_else(|| value.parse::<u32>(), |hex| u32::from_str_radix(hex, 16));
    parsed.map_err(|error| format!("invalid RVA {value:?}: {error}"))
}

fn launch_tui() -> Result<()> {
    use std::process::{Command, Stdio};

    let current_exe = std::env::current_exe()?;
    let run = |command: &mut Command| -> Result<()> {
        let status = command
            .arg("--bin")
            .arg(&current_exe)
            .stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .status()?;
        anyhow::ensure!(status.success(), "Windissect TUI exited with {status}");
        Ok(())
    };

    // Releases ship the TUI compiled into a standalone executable beside
    // this one (tui/build-exe.ts), so it needs no Node.js.
    let shipped =
        current_exe.with_file_name(format!("windissect-tui{}", std::env::consts::EXE_SUFFIX));
    if shipped.is_file() {
        return run(&mut Command::new(shipped));
    }

    // In a checkout, the TypeScript build under tui/dist runs on Node.
    let current_dir = std::env::current_dir()?;
    let repo_from_target = current_exe
        .parent()
        .and_then(Path::parent)
        .and_then(Path::parent);
    for root in [Some(current_dir.as_path()), repo_from_target]
        .into_iter()
        .flatten()
    {
        let built = root.join("tui").join("dist").join("index.js");
        if built.exists() {
            return run(Command::new("node").arg(&built));
        }
    }

    anyhow::bail!(
        "the interactive TUI is not installed next to {}.\n\
         Run `windissect --help` for the commands, or open the Windissect desktop app.\n\
         Building from source? Run `npm install` and `npm run build` in tui/.",
        current_exe.display()
    )
}

fn emit_headers_command(ir: &Path, out: &Path) -> Result<()> {
    let count = emit::emit_all_headers(&load_ir(ir)?, out)?;
    println!("wrote {count} C++ class headers to {}/", out.display());
    Ok(())
}

fn emit_rust_command(ir: &Path, out: &Path) -> Result<()> {
    emit_rust::generate_crate(&load_ir(ir)?, out)?;
    println!("wrote Rust FFI bindings crate to {}/", out.display());
    Ok(())
}

fn emit_syms_command(ir: &Path, out: &Path, name: Option<String>, base: Option<u64>) -> Result<()> {
    let db = load_ir(ir)?;
    let stem = name.unwrap_or_else(|| {
        ir.file_stem().map_or_else(
            || "syms".into(),
            |value| value.to_string_lossy().into_owned(),
        )
    });
    emit_syms::emit_syms(&db, &stem, out, base.or(db.binary.image_base).unwrap_or(0))
}

fn emit_winrt_command(ir: &[PathBuf], want: &[String], name: &str, out: &Path) -> Result<()> {
    let dbs = ir
        .iter()
        .map(|path| load_ir(path))
        .collect::<Result<Vec<_>>>()?;
    emit_winrt::emit_winrt(&dbs, want, name, out)
}

fn emit_evidence_command(ir: &Path, out: &Path) -> Result<()> {
    emit_evidence::emit(&load_ir(ir)?, out)?;
    println!("wrote strict evidence surfaces to {}/", out.display());
    Ok(())
}

fn emit_asm_command(ir: &Path, out: &Path) -> Result<()> {
    emit_asm::emit(&load_ir(ir)?, out)?;
    println!("wrote annotated assembly to {}", out.display());
    Ok(())
}

fn verify_command(ir: &Path) -> Result<()> {
    if !verify::run(&load_ir(ir)?) {
        std::process::exit(1);
    }
    Ok(())
}

fn doc_command(ir: &Path, out: &Path) -> Result<()> {
    docs::generate_all(Some(&load_ir(ir)?), out)?;
    println!("generated documentation in {}/", out.display());
    Ok(())
}

fn diff_command(
    old: &Path,
    new: &Path,
    json_out: Option<&Path>,
    markdown_out: Option<&Path>,
) -> Result<()> {
    let old_db = load_ir(old)?;
    let new_db = load_ir(new)?;
    anyhow::ensure!(
        old_db.binary.file.eq_ignore_ascii_case(&new_db.binary.file),
        "cannot diff different targets: {} vs {}",
        old_db.binary.file,
        new_db.binary.file
    );
    let report = diff::compare(&old_db, &new_db);
    if let Some(path) = json_out {
        diff::write_json(&report, path)?;
    } else {
        println!("{}", serde_json::to_string_pretty(&report)?);
    }
    if let Some(path) = markdown_out {
        diff::write_markdown(&report, path)?;
    }
    Ok(())
}

fn record_build_command(ir: &Path, root: &Path) -> Result<()> {
    let result = history::record(&load_ir(ir)?, root, Some(ir))?;
    let previous = result
        .previous
        .as_ref()
        .map_or_default(|value| format!(" (changes from {value})"));
    println!(
        "recorded {} build {}{} in {}",
        result.target,
        result.key,
        previous,
        result.directory.display()
    );
    Ok(())
}

#[derive(Subcommand)]
enum RewindowsAction {
    /// Split an IR into OUT/meta.json, OUT/structure/ and OUT/layout/ (replacing those three;
    /// anything else in OUT stays).
    Split {
        ir: PathBuf,
        #[arg(short, long)]
        out: PathBuf,
    },
    /// Join a split directory back into one IR file.
    Join {
        dir: PathBuf,
        #[arg(short, long)]
        out: PathBuf,
        /// Leave the proof graph out when `build/` is absent, as in `ReWindows` repos (their
        /// release asset has the full IR).
        #[arg(long)]
        without_build: bool,
    },
}

#[derive(Subcommand)]
enum SettingsAction {
    /// List every setting with its value, default and meaning.
    Show {
        /// Print the values as the JSON the file holds (defaults filled in).
        #[arg(long)]
        json: bool,
    },
    /// Print where the settings file is.
    Path,
    /// Print one setting's value.
    Get { key: String },
    /// Change one setting (lists comma-separated; an empty value resets it).
    Set { key: String, value: String },
    /// Put one setting back to its default.
    Reset { key: String },
    /// Open the settings file in an editor ($VISUAL, $EDITOR, else notepad or xdg-open).
    Edit,
    /// Print every setting's name, type, choices, default and value as JSON (for tools).
    Schema,
}

fn settings_command(action: SettingsAction) -> Result<()> {
    use anyhow::Context as _;
    use settings::Settings;
    let load = || Settings::load().map_err(|e| anyhow::anyhow!(e));
    match action {
        SettingsAction::Show { json } => {
            let s = load()?;
            if json {
                let values: serde_json::Map<String, serde_json::Value> = settings::KEYS
                    .iter()
                    .map(|k| (k.name.to_string(), s.get(k.name)))
                    .collect();
                println!("{}", serde_json::to_string_pretty(&values)?);
                return Ok(());
            }
            let file =
                settings::path().map_or_else(|| "(none)".into(), |p| p.display().to_string());
            println!("{file}\n");
            for k in settings::KEYS {
                let value = s.get(k.name);
                let shown = if value.is_null() {
                    "(unset)".to_string()
                } else {
                    value.to_string()
                };
                let mark = if s.is_set(k.name) { "" } else { "  (default)" };
                println!("{:<20} {shown}{mark}", k.name);
                println!("{:<20} {}", "", k.description);
            }
            println!("\nsymbol servers in use: {}", s.symbol_servers().join(", "));
            for unknown in s.unknown_keys() {
                println!("note: {unknown} is not a setting this version knows; it is kept");
            }
        }
        SettingsAction::Path => {
            let path = settings::path().context("no per-user settings folder")?;
            println!("{}", path.display());
        }
        SettingsAction::Get { key } => {
            settings::key(&key).ok_or_else(|| anyhow::anyhow!("unknown setting {key}"))?;
            println!("{}", load()?.get(&key));
        }
        SettingsAction::Set { key, value } => {
            let mut s = load()?;
            s.set_text(&key, &value).map_err(|e| anyhow::anyhow!(e))?;
            let path = s.save().map_err(|e| anyhow::anyhow!(e))?;
            println!("{key} = {} ({})", s.get(&key), path.display());
        }
        SettingsAction::Reset { key } => {
            let mut s = load()?;
            s.reset(&key).map_err(|e| anyhow::anyhow!(e))?;
            s.save().map_err(|e| anyhow::anyhow!(e))?;
            println!("{key} = {} (default)", s.get(&key));
        }
        SettingsAction::Edit => {
            let s = load()?;
            // Write the file first so the editor opens something, with the defaults the
            // user is most likely to change filled in.
            let path = match settings::path() {
                Some(p) if p.exists() => p,
                _ => {
                    let mut seeded = s;
                    for k in settings::KEYS {
                        let default = (k.default)();
                        if !seeded.is_set(k.name) && !default.is_null() {
                            seeded
                                .set_value(k.name, default)
                                .map_err(|e| anyhow::anyhow!(e))?;
                        }
                    }
                    seeded.save().map_err(|e| anyhow::anyhow!(e))?
                }
            };
            let editor = std::env::var("VISUAL")
                .or_else(|_| std::env::var("EDITOR"))
                .unwrap_or_else(|_| {
                    if cfg!(windows) {
                        "notepad".into()
                    } else {
                        "xdg-open".into()
                    }
                });
            let status = std::process::Command::new(&editor)
                .arg(&path)
                .status()
                .with_context(|| format!("starting {editor}"))?;
            anyhow::ensure!(status.success(), "{editor} exited with {status}");
            // Report a broken edit right away rather than at the next run.
            Settings::load().map_err(|e| anyhow::anyhow!(e))?;
        }
        SettingsAction::Schema => {
            println!("{}", serde_json::to_string_pretty(&load()?.schema_json())?);
        }
    }
    Ok(())
}

fn validate_pack_command(pack: &Path) -> Result<()> {
    let result = evidencepack::validate_path(pack)?;
    println!(
        "{}: {} cases, {} binaries, maturity {:?}",
        result.id, result.cases, result.binaries, result.maturity
    );
    Ok(())
}

fn import_oracle_command(ir: &Path, input: &Path, out: &Path) -> Result<()> {
    let mut db = load_ir(ir)?;
    let count = oracle::import_path(&mut db, input)?;
    diff::atomic_write(out, &serde_json::to_vec_pretty(&db)?)?;
    println!(
        "imported {count} oracle observations into {}",
        out.display()
    );
    Ok(())
}

fn refine_command(options: &RefineArgs) -> Result<()> {
    let mut db = load_ir(&options.ir)?;
    let recovered = refine::apply_generic_rules(&mut db);
    if let Some(reference) = options.reference.as_deref() {
        println!(
            "reference candidates: {}",
            refine::import_candidates(&mut db, reference)?
        );
    }
    if options.semantic_mode {
        run_semantic_refinement(&mut db, options)?;
    }
    let report = refine::compare(&db, options.reference.as_deref(), recovered)?;
    refine::write(&report, &options.out)?;
    if let Some(path) = options.out_ir.as_ref() {
        diff::atomic_write(path, &serde_json::to_vec_pretty(&db)?)?;
    }
    print_refine_summary(&report, &options.out);
    Ok(())
}

fn run_semantic_refinement(db: &mut Database, options: &RefineArgs) -> Result<()> {
    let binary = options
        .binary
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("--binary is required when --semantic is enabled"))?;
    semantic::validate_target(db, binary)?;
    if let Some(path) = &options.pdb {
        anyhow::ensure!(
            path.is_file(),
            "semantic PDB does not exist: {}",
            path.display()
        );
    }
    if let Some(path) = &options.manual_layout {
        let imported = semantic::import_manual_layout(db, path)?;
        println!("manual semantic evidence: {imported} fields");
    }
    semantic::project(db);
    let parent = options
        .semantic_out
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)?;
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_nanos();
    let staged = parent.join(format!(
        ".windissect-semantic-{}-{nonce}",
        std::process::id()
    ));
    std::fs::create_dir(&staged)?;
    run_semantic_probe(db, binary, options, &staged)?;
    semantic::project(db);
    let summary = semantic_emit::emit(db, &staged)?;
    let checks = semantic_validate::run(&staged, &semantic_emit::target_stem(&db.binary.file))?;
    anyhow::ensure!(
        checks.iter().all(|check| check.status == "passed"),
        "semantic compiler round-trip failed; see {}/layout-check/compiler-validation.json",
        staged.display()
    );
    let recovery = recovery_plan::emit(db, &staged)?;
    diff::atomic_write(
        &staged.join("analysis-manifest.json"),
        &serde_json::to_vec_pretty(&serde_json::json!({
            "schema": 1, "binary_sha256": db.binary.sha256,
            "validation": checks, "representation": "storage-view", "abi_alignment_verified": false
        }))?,
    )?;
    let previous = parent.join(format!(
        ".windissect-previous-{}-{nonce}",
        std::process::id()
    ));
    let had_previous = options.semantic_out.exists();
    if had_previous {
        std::fs::rename(&options.semantic_out, &previous)?;
    }
    if let Err(error) = std::fs::rename(&staged, &options.semantic_out) {
        if had_previous {
            std::fs::rename(&previous, &options.semantic_out)?;
        }
        return Err(error.into());
    }
    println!(
        "semantic: {} verified/{} candidate complete classes, {} verified field/storage facts ({} named, {} unnamed), {} verified bases, {} verified vtables/{} slots, {} verified/{} candidate enums -> {}",
        summary.verified_classes,
        summary.candidate_classes,
        summary.verified_fields,
        summary.verified_named_fields,
        summary.verified_storage_slots,
        summary.verified_bases,
        summary.verified_vtables,
        summary.verified_vtable_slots,
        summary.verified_enums,
        summary.candidate_enums,
        options.semantic_out.display()
    );
    println!(
        "recovery plan: {} gaps across {} kinds ({} priority-zero) -> {}",
        recovery.total,
        recovery.kinds,
        recovery.critical,
        options.semantic_out.join("recovery-plan.json").display()
    );
    Ok(())
}

fn run_semantic_probe(
    db: &mut Database,
    binary: &Path,
    options: &RefineArgs,
    output: &Path,
) -> Result<()> {
    let probe_out = output.join("probe-result.json");
    if let Some(manifest_path) = &options.probe_manifest {
        let manifest = semantic_probe::load_and_validate(db, binary, manifest_path)?;
        semantic_probe::run_isolated(binary, manifest_path, &probe_out, manifest.timeout_ms)?;
        let imported = semantic_probe::import_result(db, &probe_out)?;
        println!(
            "semantic probe: {} operations, {} imported proofs -> {}",
            manifest.operations.len(),
            imported,
            probe_out.display()
        );
        return Ok(());
    }
    semantic_probe::write_static_only(db, &probe_out)?;
    println!(
        "semantic probe: static-only (runtime calls require --probe-manifest) -> {}",
        probe_out.display()
    );
    Ok(())
}

fn print_refine_summary(report: &refine::RefineReport, out: &Path) {
    println!(
        "refine: {} generic recoveries, {} common methods, {} reference-only ({} implementation-backed known-class, {} implementation-backed total, {} declaration-only, {} stubs, {} inline, {} pure-virtual, {} special-member, {} absent-class), {} signature conflicts -> {}",
        report.generic_recoveries_applied,
        report.common_methods,
        report.reference_only.len(),
        report.reference_only_known_class,
        report.reference_only_implemented,
        report.reference_only_declaration_only,
        report.reference_only_stubs,
        report.reference_only_inline,
        report.reference_only_pure_virtual,
        report.reference_only_special_member,
        report.reference_only_unknown_class,
        report.signature_conflicts.len(),
        out.display()
    );
    println!(
        "recovery jobs: {} total, {} verified, {} candidate, {} unresolved, {} withheld",
        report.recovery_jobs,
        report.recovery_verified,
        report.recovery_candidates,
        report.recovery_unresolved,
        report.recovery_withheld
    );
}

fn score_semantic_command(
    ir: &Path,
    oracle_path: &Path,
    precision_threshold: f64,
    out: Option<&Path>,
) -> Result<()> {
    let score = semantic_score::score(&load_ir(ir)?, oracle_path, precision_threshold)?;
    let json = serde_json::to_vec_pretty(&score)?;
    if let Some(path) = out {
        diff::atomic_write(path, &json)?;
    } else {
        println!("{}", String::from_utf8(json)?);
    }
    anyhow::ensure!(
        score.passed,
        "semantic precision {:.6} is below threshold {:.6}",
        score.precision,
        score.threshold
    );
    Ok(())
}

fn scorecard_command(
    inputs: &[PathBuf],
    json_out: Option<&Path>,
    markdown_out: Option<&Path>,
) -> Result<()> {
    let irs = scorecard::collect_irs(inputs)?;
    anyhow::ensure!(!irs.is_empty(), "no IR files found in the given inputs");
    let mut modules = Vec::with_capacity(irs.len());
    for ir in &irs {
        let module = ir.file_stem().map_or_else(
            || ir.display().to_string(),
            |s| s.to_string_lossy().into_owned(),
        );
        // A directory can hold JSON that is not an IR; skip it rather than fail the run.
        let db = match load_ir(ir) {
            Ok(db) => db,
            Err(error) => {
                eprintln!("skipping {}: {error}", ir.display());
                continue;
            }
        };
        let score = match scorecard::projection_for(ir, &db)? {
            scorecard::Projection::Absent => scorecard::score_module(&module, &db, None),
            scorecard::Projection::Matched { path, model } => {
                let mut score = scorecard::score_module(&module, &db, Some(&model));
                score.semantic_source = Some(path.display().to_string());
                score
            }
            scorecard::Projection::Refused { path, reason } => {
                eprintln!(
                    "{module}: not using {}: {reason}; counting the IR's own semantic section",
                    path.display()
                );
                let mut score = scorecard::score_module(&module, &db, None);
                score.semantic_refused = Some(reason);
                score
            }
        };
        modules.push(score);
    }
    let card = scorecard::assemble(modules);
    print!("{}", scorecard::render_table(&card));
    if let Some(path) = json_out {
        diff::atomic_write(path, &serde_json::to_vec_pretty(&card)?)?;
    }
    if let Some(path) = markdown_out {
        diff::atomic_write(path, scorecard::render_markdown(&card).as_bytes())?;
    }
    Ok(())
}

fn load_ir(path: &Path) -> Result<Database> {
    let bytes = std::fs::read(path)?;
    Ok(serde_json::from_slice::<Database>(&bytes)?.migrate())
}

fn emit_cpp(qualified: &str, ir: &Path) -> Result<()> {
    let db = load_ir(ir)?;
    let (ns, class) = qualified.rsplit_once("::").unwrap_or(("", qualified));
    print!("{}", emit::cpp_class(&db, ns, class));
    Ok(())
}

fn list_classes(ir: &Path) -> Result<()> {
    let db = load_ir(ir)?;
    for (ns, class, n) in emit::classes(&db).into_iter().take(30) {
        println!("{n:5}  {ns}::{class}");
    }
    Ok(())
}

/// Reflection, then the vftable-prefix comparison of the template bases it
/// names. The comparison also needs rtti's named slots, so it runs here; it
/// records evidence, not proof. Returns how many bases matched.
fn recover_reflection_and_prefix_bases(db: &mut Database, pe_bytes: &[u8]) -> usize {
    reflection::recover_reflection(db, pe_bytes);
    prefix_base::record_template_base_prefixes(db)
}

pub(crate) fn extract_to(
    dll: &Path,
    out: &Path,
    pdb: Option<&Path>,
    retain_instruction_graph: bool,
) -> Result<()> {
    extract_streamed(
        dll,
        out,
        pdb,
        retain_instruction_graph,
        stream::StreamMode::Ram,
    )
}

/// [`extract_to`] with instruction streams kept where `stream` says until the IR is written.
#[expect(
    clippy::too_many_lines,
    reason = "sequential extraction pipeline kept together for clear phase timing"
)]
pub(crate) fn extract_streamed(
    dll: &Path,
    out: &Path,
    pdb: Option<&Path>,
    retain_instruction_graph: bool,
    stream: stream::StreamMode,
) -> Result<()> {
    file_access::ensure_readable(dll)?;
    let extraction_started = Instant::now();
    let mut phase_started = extraction_started;
    if let Some(path) = pdb {
        anyhow::ensure!(path.exists(), "PDB does not exist: {}", path.display());
    }
    let mut ex = extract::from_pe(dll, pdb, retain_instruction_graph)?;
    eprintln!(
        "[timing] pe-and-pdb-symbols: {:.3}s",
        phase_started.elapsed().as_secs_f64()
    );
    phase_started = Instant::now();

    for s in &mut ex.symbols {
        if let Some(d) = demangle::demangle(&s.mangled) {
            s.sig = demangle::parse_decl(&d);
            s.demangled = Some(d);
        }
        s.library = is_library(&s.mangled, s.demangled.as_deref());
        s.kind = demangle::classify(s);
    }
    eprintln!(
        "[timing] demangle-and-signatures: {:.3}s",
        phase_started.elapsed().as_secs_f64()
    );
    phase_started = Instant::now();

    let mut db = Database {
        schema: SCHEMA_VERSION,
        generated: date_today(),
        tool: format!(
            "windissect {} (goblin, msvc-demangler, pdb)",
            env!("CARGO_PKG_VERSION")
        ),
        analysis: ANALYSIS_REVISION,
        binary: ex.info,
        symbols: ex.symbols,
        pdb_records: ex.pdb_records,
        syscall_tables: std::mem::take(&mut ex.syscall_tables),
        ..Default::default()
    };
    let pdb_coverage = ex.pdb_coverage.take();

    if pdb.is_none() {
        db.type_recovery = serde_json::json!({
            "status": "unavailable-no-pdb",
            "reason": "no PDB was supplied; PE-native analysis remains available"
        });
    }

    // Phase B.5: PDB Type/Layout/VTable Recovery (if PDB provided)
    if let Some(pdb_path) = pdb {
        let extracted_types = pdbtype::extract_types(pdb_path)?;
        pdbtype::enrich_database_with_types(&mut db, &extracted_types);
    }
    eprintln!(
        "[timing] pdb-types: {:.3}s",
        phase_started.elapsed().as_secs_f64()
    );
    phase_started = Instant::now();

    // Phase C: Static Enrichment (function sizes, reloc-normalized body hashes, call graph, Win32 imports)
    let pe_bytes = std::fs::read(dll)?;
    let mut plan = stream::StreamPlan::new(stream, retain_instruction_graph, out);
    enrich::enrich_database(&mut db, &pe_bytes, &mut plan)?;
    drop(plan);
    eprintln!(
        "[timing] disassembly-and-cfg: {:.3}s",
        phase_started.elapsed().as_secs_f64()
    );
    phase_started = Instant::now();

    // Phase C.5: recover MSVC vftables directly from PE data. This remains
    // available when Microsoft's public PDB has an empty/stripped TPI stream.
    rtti::recover(&mut db, &pe_bytes)?;
    eprintln!(
        "[timing] pe-rtti: {:.3}s",
        phase_started.elapsed().as_secs_f64()
    );
    phase_started = Instant::now();

    // Phase C.75: conservative exact-build member-offset recovery.  This only
    // records direct `this + displacement` observations; it does not pretend
    // that an observed store is enough to assign a semantic field name.
    layoutinfer::recover(&mut db, &pe_bytes, retain_instruction_graph)?;
    eprintln!(
        "[timing] layout-inference: {:.3}s",
        phase_started.elapsed().as_secs_f64()
    );
    phase_started = Instant::now();

    // Phase D: Reflection System Recovery
    let prefix_bases = recover_reflection_and_prefix_bases(&mut db, &pe_bytes);
    eprintln!(
        "[timing] reflection: {:.3}s ({prefix_bases} template bases with matching vftable prefixes)",
        phase_started.elapsed().as_secs_f64()
    );
    phase_started = Instant::now();

    if let Some(coverage) = pdb_coverage {
        if let Some(object) = db.type_recovery.as_object_mut() {
            object.insert("pdb_stream_coverage".into(), coverage);
        } else {
            db.type_recovery =
                serde_json::json!({ "status": "pdb-stream-inventory", "coverage": coverage });
        }
    }

    if let Some(parent) = out.parent() {
        std::fs::create_dir_all(parent)?;
    }
    // Run consumers before discarding the graph for compact serialization.
    refine::apply_generic_rules(&mut db);
    eprintln!(
        "[timing] generic-rules: {:.3}s",
        phase_started.elapsed().as_secs_f64()
    );
    phase_started = Instant::now();
    // Last, so no later pass rewrites them: the service tables' claims start unproven and
    // `windissect syscalls --stubs` proves them.
    syscalls::build_proofs(&mut db);
    eprintln!(
        "[timing] syscall-proofs: {:.3}s",
        phase_started.elapsed().as_secs_f64()
    );
    phase_started = Instant::now();
    configure_instruction_retention(&mut db, retain_instruction_graph);
    eprintln!(
        "[timing] instruction-retention: {:.3}s",
        phase_started.elapsed().as_secs_f64()
    );
    phase_started = Instant::now();
    let serialized_bytes = write_ir_atomic(out, &db, retain_instruction_graph)?;
    eprintln!(
        "[timing] serialize-ir: {:.3}s ({} bytes)",
        phase_started.elapsed().as_secs_f64(),
        serialized_bytes
    );
    eprintln!(
        "[timing] total-extraction: {:.3}s",
        extraction_started.elapsed().as_secs_f64()
    );
    report(&db, out);
    Ok(())
}

fn write_ir_atomic(path: &Path, db: &Database, pretty: bool) -> Result<u64> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)?;
    let temporary = path.with_extension(format!(
        "{}.tmp",
        path.extension()
            .and_then(|extension| extension.to_str())
            .unwrap_or("data")
    ));

    {
        let file = std::fs::File::create(&temporary)?;
        let mut writer = BufWriter::new(file);
        if pretty {
            serde_json::to_writer_pretty(&mut writer, db)?;
        } else {
            serde_json::to_writer(&mut writer, db)?;
        }
        writer.flush()?;
    }

    let length = std::fs::metadata(&temporary)?.len();
    if path.exists() {
        std::fs::remove_file(path)?;
    }
    std::fs::rename(&temporary, path)?;
    Ok(length)
}

fn configure_instruction_retention(db: &mut Database, retain: bool) {
    if !retain {
        // The instruction streams and CFG are what make an IR huge (shell32: 14 MB without
        // them, 554 MB with); the function list itself (RVA, size, symbols) is small, and
        // a viewer can list functions from it, so only the streams go. Freeing them is
        // millions of small deallocations (two minutes for Blender), so they are moved out
        // and freed on another thread while the IR is written.
        let streams: Vec<_> = db
            .functions
            .iter_mut()
            .map(|function| {
                (
                    std::mem::take(&mut function.instructions),
                    std::mem::take(&mut function.cfg_edges),
                )
            })
            .collect();
        std::thread::spawn(move || drop(streams));
    }
    db.capabilities
        .retain(|capability| capability.id != "canonical-x86-instructions-cfg-retention");
    db.capabilities.push(Capability {
        id: "canonical-x86-instructions-cfg-retention".into(),
        status: if retain {
            CapabilityStatus::Supported
        } else {
            CapabilityStatus::Unsupported
        },
        analyzer: "extract".into(),
        reason: if retain {
            format!(
                "{} decoded function records retained by explicit pgressive mode",
                db.functions.len()
            )
        } else {
            "decoded instructions were consumed by proof recovery and omitted from compact binding IR; use pgressive mode to retain them".into()
        },
    });
}

/// CRT/STL/ETW boilerplate: real code, but not the target's own.
pub(crate) fn is_library(mangled: &str, demangled: Option<&str>) -> bool {
    const DECORATED_MARKERS: &[&str] = &[
        "_tlg",
        "@std@@",
        "@Concurrency@@",
        "@wil@@",
        "_CRT",
        "__scrt",
        "@_Cnd",
        "@_Mtx",
    ];
    const C_RUNTIME_NAMES: &[&str] = &[
        "atexit", "free", "malloc", "realloc", "calloc", "wcscmp", "wcslen", "wcscpy", "memcpy",
        "memset", "memmove", "memcmp", "acosf", "ceilf", "cosf", "expf", "floor", "floorf", "powf",
        "sin", "sinf", "sqrt", "sqrtf", "abs", "labs",
    ];
    if DECORATED_MARKERS
        .iter()
        .any(|pattern| mangled.contains(pattern))
    {
        return true;
    }
    let plain_name = mangled.strip_prefix("__imp_").unwrap_or(mangled);
    let plain_name = plain_name.strip_prefix('_').unwrap_or(plain_name);
    if !mangled.starts_with('?') && C_RUNTIME_NAMES.contains(&plain_name) {
        return true;
    }
    if let Some(d) = demangled {
        const D: &[&str] = &["std::", "Concurrency::", "wil::"];
        return D.iter().any(|p| d.contains(p));
    }
    false
}

fn report(db: &Database, out: &Path) {
    let (mut exported, mut internal, mut library, mut parsed) = (0, 0, 0, 0);
    let mut by_kind: BTreeMap<String, usize> = BTreeMap::new();
    for s in &db.symbols {
        if s.exported {
            exported += 1;
        } else {
            internal += 1;
        }
        if s.library {
            library += 1;
        }
        if s.sig.parse_ok {
            parsed += 1;
        }
        if !s.library {
            *by_kind.entry(format!("{:?}", s.kind)).or_default() += 1;
        }
    }
    let n = db.symbols.len();
    println!("wrote {}", out.display());
    println!(
        "binary:     {} · pdb_guid {:?}",
        db.binary.file, db.binary.pdb_guid
    );
    println!("symbols:    {n}  ({exported} exported, {internal} internal)");
    println!("library:    {library} boilerplate (flagged, emitters skip)");
    let parsed_percent = if n == 0 {
        0.0
    } else {
        let total = u32::try_from(n).map_or(f64::INFINITY, f64::from);
        100.0 * f64::from(parsed) / total
    };
    println!("signatures: {parsed} structured ({parsed_percent:.1}%)");
    println!("target-owned symbols, by shape:");
    let mut kinds: Vec<_> = by_kind.into_iter().collect();
    kinds.sort_by_key(|item| std::cmp::Reverse(item.1));
    for (k, c) in kinds {
        println!("  {k:10} {c}");
    }
    // Provenance is preserved as the identity source. Keep the categories
    // explicit: no-PDB recovery adds linker-authored unwind records, so
    // treating every non-PDB symbol as an export would be misleading.
    let provenance_count = |provenance| {
        db.symbols
            .iter()
            .filter(|symbol| symbol.provenance == provenance)
            .count()
    };
    let pdb_named = provenance_count(Provenance::Pdb);
    let exported_symbols = provenance_count(Provenance::PeExport);
    let unwind_functions = provenance_count(Provenance::PeUnwind);
    let unwind_handlers = provenance_count(Provenance::PeUnwindHandler);
    let guard_cf_functions = provenance_count(Provenance::PeGuardCf);
    let call_targets = provenance_count(Provenance::PeCallTarget);
    let tail_targets = provenance_count(Provenance::PeTailTarget);
    let safe_seh_handlers = provenance_count(Provenance::PeSafeSeh);
    let entry_points = provenance_count(Provenance::PeEntryPoint);
    let rtti_tables = provenance_count(Provenance::PeRtti);
    let other = n
        - pdb_named
        - exported_symbols
        - unwind_functions
        - unwind_handlers
        - guard_cf_functions
        - call_targets
        - tail_targets
        - safe_seh_handlers
        - entry_points
        - rtti_tables;
    println!(
        "provenance: {pdb_named} PDB, {exported_symbols} export table, \
         {unwind_functions} PE unwind, {unwind_handlers} unwind handlers, \
         {guard_cf_functions} Guard CF, {safe_seh_handlers} SafeSEH, {entry_points} entry point, \
         {call_targets} direct-call candidates, {tail_targets} tail-target candidates, \
         {rtti_tables} RTTI vftables, {other} other"
    );
}

/// UTC yyyy-mm-dd from the system clock, without a chrono dependency.
pub(crate) fn date_today() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let days = i64::try_from(secs / 86_400).unwrap_or(i64::MAX);
    let (mut y, mut d) = (1970i64, days);
    loop {
        let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
        let dy = if leap { 366 } else { 365 };
        if d < dy {
            break;
        }
        d -= dy;
        y += 1;
    }
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let ml = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    let mut m = 0usize;
    while d >= ml[m] {
        d -= ml[m];
        m += 1;
    }
    format!("{y:04}-{:02}-{:02}", m + 1, d + 1)
}

#[cfg(test)]
mod main_tests {
    use super::{configure_instruction_retention, is_library};
    use crate::model::{Database, FunctionAnalysis};

    #[test]
    fn crt_names_require_symbol_boundaries() {
        assert!(is_library("memcpy", None));
        assert!(is_library("__imp_memcpy", None));
        assert!(!is_library(
            "?SetDynamicScaling@DUIXmlParser@DirectUI@@QEAAXW4DynamicScaleParsing@2@@Z",
            Some("DirectUI::DUIXmlParser::SetDynamicScaling(DirectUI::DynamicScaleParsing)")
        ));
        assert!(!is_library("?GetFreeValue@Widget@@QEAAXXZ", None));
    }

    #[test]
    fn compact_ir_discards_only_retained_instruction_records() {
        let mut db = Database {
            functions: vec![FunctionAnalysis {
                rva: 0x1000,
                size: 1,
                symbol_ids: vec!["sample".into()],
                instructions: Vec::new(),
                cfg_edges: Vec::new(),
                spilled: None,
            }],
            ..Database::default()
        };

        configure_instruction_retention(&mut db, false);

        assert_eq!(db.functions.len(), 1, "the function list stays");
        assert!(db.functions[0].instructions.is_empty() && db.functions[0].cfg_edges.is_empty());
        assert!(db.capabilities.iter().any(|capability| {
            capability.id == "canonical-x86-instructions-cfg-retention"
                && matches!(
                    capability.status,
                    crate::model::CapabilityStatus::Unsupported
                )
        }));
    }
}

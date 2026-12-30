# CLI, TUI and GUI

Windissect has three front ends over one engine. They are meant to be 1:1:1: whatever
the CLI can do, the TUI and the GUI can do too, with the same settings.

## How they stay in step

- **One command list.** `windissect commands --json` describes every command and
  argument, generated from the CLI's own definitions (name, help, defaults, choices,
  whether an argument is a path). Nothing is listed by hand.
- **GUI: All commands** (Tools → All commands) builds a form for every command from that
  description and runs it with the same engine, streaming into the Output panel. A new
  CLI command appears there without a GUI change.
- **TUI** has a guided workflow for every command. Its test
  (`tui/test/commands.test.ts`) fails if a CLI command has no workflow, and compares its
  list against `windissect commands --json` from the release build.
- **One settings file**: `%APPDATA%\Windissect\settings.json` (`$XDG_CONFIG_HOME/Windissect`
  elsewhere). `windissect settings`, the TUI's Settings workflow and the GUI's Settings
  page all read and write it through the same schema (`windissect settings schema`), and
  the fleet reads its `symbol_servers`.

## Matrix

| | CLI | TUI | GUI |
|---|---|---|---|
| Every command | yes | a workflow per command | All commands page (generated) |
| Settings | `windissect settings` | Settings workflow | Settings page, plus themes |
| Analyse a module (extract, PDB, verify) | `analyze`, `extract`, `verify` | guided | Start page |
| Browse the IR | `classes`, JSON | output files | every section, inspector, Go to |
| Emitters (headers, Rust, syms, docs, evidence) | `emit-*`, `doc` | guided | Tools sidebar, All commands |
| System calls | `syscalls` | guided | All commands |
| Diff, history, catalog | `diff`, `record-build`, `catalog` | guided | All commands |
| ReWindows storage (split, join) | `rewindows split`, `rewindows join` | guided | All commands |
| Update, rollback | `update`, `rollback` | guided | All commands |
| Themes | — | — | dark, light, system, midnight, high contrast, mono |

"All commands" means the GUI runs the command and shows its output. Dedicated views
(a syscall table, a diff view, an update banner) are planned on top of it; they are
conveniences, not missing capability.

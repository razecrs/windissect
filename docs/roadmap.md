# Roadmap

Planned work that is not a bug. Bugs and limits live in
[known-issues.md](known-issues.md).

## Linux

The CLI, the fleet and the desktop app run on Linux. That covers the PDB
download, the same verify checks as on Windows, a title bar with resizable
edges, Discord status, a DLL list from a mounted Windows install, and a
tarball with a per-user installer (`scripts/package-linux.sh`). Still open:

- **First CI run of `release-linux.yml`.** It builds on Ubuntu 22.04 for an
  older glibc floor. Its package list hasn't been tested on a clean runner.
- **Check against real setups.** Edge dragging, Discord (native, Flatpak and
  Snap) and NTFS mounts under `/media` have only been tested in WSL or with
  fakes.
- **GUI in per-push CI.** For now only tag builds compile the GUI. A separate
  `cargo check -p windissect-gui` job would catch regressions sooner.

## v1.5.0: Settings and appearance

Shipped in v1.5.0:

- **Settings tab.** Opened from the gear in the activity bar, sharing the
  schema with `windissect settings` and the TUI's Settings workflow.
- **Themes.** Five built-in palettes (`dark`, `light`, `midnight`,
  `high-contrast`, `mono`) plus `system` (reads the OS appearance on startup and
  on apply).
- **Font and size picker.** Configurable monospace `font` (default `Cascadia Mono`)
  and `font_size` (9–24 pt, default 13) scaling the window.
- **Persisted settings.** Saved to `%APPDATA%\Windissect\settings.json`
  (`$XDG_CONFIG_HOME/Windissect/settings.json` elsewhere) and applied before the
  window opens.
- **Bundled docs.** `README.md`, `docs/*.md`, and `gui/DISCORD.md` (as
  `docs/discord.md`) ship beside the executable in both Windows and Linux
  packages so the Docs sidebar works outside a checkout.

Still open for post-1.5:

- **Live OS theme listener.** `system` currently reads the OS appearance when
  applied; watching for runtime OS theme switches is not yet wired up.
- **Consolas fallback.** Explicitly fall back to `Consolas` when the chosen
  font is missing.
- **Custom accent colour.** Allow overriding the active palette's accent colour.
- **Windows 11 Mica / Acrylic backdrop.** Optional translucent window backdrop
  with solid fallback on Windows 10 or when transparency is disabled.
- **Linux real-setup verification.** Verify edge dragging, Discord (native,
  Flatpak, Snap) and NTFS mounts outside WSL/fakes.

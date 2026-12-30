//! The GUI's colour themes (settings.json "theme") and code font ("font"). Drawing code reads
//! the current palette through `pal()`; `apply` switches it, and gpui-kit's own widgets with
//! it, when the settings change.

use std::sync::RwLock;
use std::sync::atomic::{AtomicUsize, Ordering};

pub struct Palette {
    pub name: &'static str,
    /// gpui-kit widgets follow this.
    pub dark: bool,
    pub editor: u32,
    pub chrome: u32,
    pub raised: u32,
    pub hover: u32,
    pub select: u32,
    pub line: u32,
    pub text: u32,
    pub muted: u32,
    pub faint: u32,
    pub accent: u32,
    pub good: u32,
    pub warn: u32,
    pub bad: u32,
    /// The mark's colour (matte periwinkle in the dark themes, as in assets/brand).
    pub mark: u32,
}

pub const PALETTES: [Palette; 5] = [
    Palette {
        name: "dark",
        dark: true,
        editor: 0x0e1013,
        chrome: 0x15181d,
        raised: 0x1c2027,
        hover: 0x22272f,
        select: 0x1d2a42,
        line: 0x262b33,
        text: 0xd7dae0,
        muted: 0x8a919c,
        faint: 0x5d6470,
        accent: 0x6d9cff,
        good: 0x5fd4a0,
        warn: 0xe6b450,
        bad: 0xff7a85,
        mark: 0xc9d6f2,
    },
    Palette {
        name: "light",
        dark: false,
        editor: 0xffffff,
        chrome: 0xf3f4f6,
        raised: 0xe9ebef,
        hover: 0xe1e4ea,
        select: 0xd8e4fb,
        line: 0xd3d8df,
        text: 0x1f2328,
        muted: 0x57606a,
        faint: 0x8b939e,
        accent: 0x2f6fde,
        good: 0x1a7f50,
        warn: 0x9a6700,
        bad: 0xcf222e,
        mark: 0x4a5a85,
    },
    Palette {
        name: "midnight",
        dark: true,
        editor: 0x0a0f1f,
        chrome: 0x0f1630,
        raised: 0x151f40,
        hover: 0x1b274d,
        select: 0x22355f,
        line: 0x24305a,
        text: 0xdbe2f5,
        muted: 0x8d9bc0,
        faint: 0x5c6a90,
        accent: 0x8aa8ff,
        good: 0x63d6a8,
        warn: 0xf0c060,
        bad: 0xff8095,
        mark: 0xc9d6f2,
    },
    Palette {
        name: "high-contrast",
        dark: true,
        editor: 0x000000,
        chrome: 0x0a0a0a,
        raised: 0x161616,
        hover: 0x262626,
        select: 0x003b80,
        line: 0x9a9a9a,
        text: 0xffffff,
        muted: 0xe6e6e6,
        faint: 0xc4c4c4,
        accent: 0x4cc2ff,
        good: 0x3ff23f,
        warn: 0xffd700,
        bad: 0xff5c5c,
        mark: 0xffffff,
    },
    // Grayscale throughout: tones still differ by shade, and every row keeps its word.
    Palette {
        name: "mono",
        dark: true,
        editor: 0x111111,
        chrome: 0x181818,
        raised: 0x202020,
        hover: 0x2a2a2a,
        select: 0x363636,
        line: 0x2e2e2e,
        text: 0xe2e2e2,
        muted: 0x9c9c9c,
        faint: 0x6c6c6c,
        accent: 0xd6d6d6,
        good: 0xf2f2f2,
        warn: 0xb4b4b4,
        bad: 0x8a8a8a,
        mark: 0xd6d6d6,
    },
];

static CURRENT: AtomicUsize = AtomicUsize::new(0);
static FONT: RwLock<Option<String>> = RwLock::new(None);
static FONT_SIZE: AtomicUsize = AtomicUsize::new(13);
const DEFAULT_FONT: &str = "Cascadia Mono";

/// The window's rem size for the configured text size: 13 pt (the default) is gpui's
/// usual 16 px rem, and the whole layout scales with it.
pub fn rem() -> f32 {
    FONT_SIZE.load(Ordering::Relaxed) as f32 * 16.0 / 13.0
}

/// Apply the settings' theme, font and text size, gpui-kit's widgets included.
pub fn apply_settings(s: &crate::settings::Settings, cx: &mut gpui_kit::App) {
    let os_dark = matches!(
        cx.window_appearance(),
        gpui_kit::WindowAppearance::Dark | gpui_kit::WindowAppearance::VibrantDark
    );
    let theme = s.text("theme").unwrap_or_else(|| "dark".into());
    let dark = apply(&theme, os_dark, s.text("font").as_deref());
    let size = s.number("font_size").unwrap_or(13).clamp(9, 24);
    FONT_SIZE.store(usize::try_from(size).unwrap_or(13), Ordering::Relaxed);
    let mode = if dark {
        gpui_kit::component::ThemeMode::Dark
    } else {
        gpui_kit::component::ThemeMode::Light
    };
    gpui_kit::component::Theme::change(mode, None, cx);
}

/// The palette in use.
pub fn pal() -> &'static Palette {
    &PALETTES[CURRENT.load(Ordering::Relaxed).min(PALETTES.len() - 1)]
}

/// The code font in use.
pub fn mono() -> String {
    FONT.read()
        .ok()
        .and_then(|f| f.clone())
        .unwrap_or_else(|| DEFAULT_FONT.to_string())
}

/// The palette a theme name stands for; "system" picks light or dark by the OS.
pub fn resolve(theme: &str, os_dark: bool) -> usize {
    let name = match theme {
        "system" if os_dark => "dark",
        "system" => "light",
        other => other,
    };
    PALETTES.iter().position(|p| p.name == name).unwrap_or(0)
}

/// Switch to a theme and font; returns whether the palette is dark (for gpui-kit).
pub fn apply(theme: &str, os_dark: bool, font: Option<&str>) -> bool {
    CURRENT.store(resolve(theme, os_dark), Ordering::Relaxed);
    if let Ok(mut f) = FONT.write() {
        *f = font
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
    }
    pal().dark
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_settings_theme_has_a_palette() {
        for name in crate::settings::THEMES {
            if *name == "system" {
                continue;
            }
            assert_eq!(PALETTES[resolve(name, true)].name, *name);
        }
        assert_eq!(PALETTES[resolve("system", false)].name, "light");
        assert_eq!(PALETTES[resolve("system", true)].name, "dark");
        assert_eq!(PALETTES[resolve("unknown", true)].name, "dark");
    }
}

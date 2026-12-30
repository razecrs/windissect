//! Windissect desktop: a front end for the Windissect CLI.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

// GPUI's derive macros name `gpui::`; the Kit stands in for it.
extern crate gpui_kit as gpui;

mod assets;
mod commands;
mod discord;
mod engine;
mod ir;
mod mermaid;
// The CLI's settings module, so both read and write settings.json the same way. Parts
// only the CLI uses (reset, schema) are dead here, not there.
#[path = "../../src/settings.rs"]
#[allow(dead_code)]
mod settings;
mod shell;
mod snow;
mod theme;

use gpui_kit::*;

fn main() {
    gpui_kit::application()
        .with_assets(assets::Assets)
        .run(move |cx| {
            gpui_kit::init(cx);
            // The shared settings' theme, font and text size (settings.json; see theme.rs).
            theme::apply_settings(&settings::Settings::load_or_default(), cx);
            cx.bind_keys([KeyBinding::new("ctrl-p", shell::GoTo, None)]);
            let bounds = initial_bounds(cx);
            gpui_kit::open_window(window_options(bounds), cx, |window, cx| {
                cx.new(|cx| shell::Shell::new(window, cx))
            })
            .expect("failed to open the Windissect window");
        });
}

/// 1360×860 when it fits, otherwise 92% of the screen's usable area (above the taskbar),
/// centred there. A fixed size taller than a scaled laptop screen opened with the title
/// bar above the top edge.
fn initial_bounds(cx: &App) -> Bounds<Pixels> {
    let wanted = size(px(1360.), px(860.));
    let Some(display) = cx.primary_display() else {
        return Bounds::centered(None, wanted, cx);
    };
    let area = display.visible_bounds();
    let fitted = size(
        wanted.width.min(area.size.width * 0.92),
        wanted.height.min(area.size.height * 0.92),
    );
    Bounds {
        origin: point(
            area.origin.x + (area.size.width - fitted.width) / 2.,
            area.origin.y + (area.size.height - fitted.height) / 2.,
        ),
        size: fitted,
    }
}

/// Windows draws its own title bar. Linux compositors often don't (GNOME and
/// WSLg have no server-side decorations), so there the window is client
/// decorated and the shell renders a title bar with its own window buttons.
///
/// The rest of the frame is not ours to draw. `gpui_kit::open_window` mounts
/// the Kit's root, whose window plugin wraps every client-decorated window in
/// gpui-component's `WindowBorder`: it sets the client inset, draws the border
/// and shadow, shows resize cursors along the edges and corners, and starts
/// the compositor's resize on mouse down, skipping tiled sides. Wrapping the
/// shell in a second resize frame would double the inset and the hit bands.
fn window_options(bounds: Bounds<Pixels>) -> WindowOptions {
    let window_bounds = Some(WindowBounds::Windowed(bounds));
    if cfg!(target_os = "linux") {
        WindowOptions {
            window_bounds,
            window_decorations: Some(WindowDecorations::Client),
            titlebar: Some(TitlebarOptions {
                title: Some("Windissect".into()),
                ..gpui_kit::component::TitleBar::title_bar_options()
            }),
            app_id: Some("windissect".into()),
            ..gpui_kit::component::TitleBar::window_options()
        }
    } else {
        WindowOptions {
            window_bounds,
            titlebar: Some(TitlebarOptions {
                title: Some("Windissect".into()),
                ..Default::default()
            }),
            ..Default::default()
        }
    }
}

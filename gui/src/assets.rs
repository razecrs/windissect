//! Icons the window uses, embedded: a handful of Lucide SVGs (ISC licence,
//! assets/LICENSE-LUCIDE) on top of GPUI Kit's default component icons.

use std::borrow::Cow;

use gpui_kit::{AssetSource, SharedString};

macro_rules! icons {
    ($($name:literal),* $(,)?) => {
        &[$((concat!("windissect/", $name, ".svg"), include_bytes!(concat!("../assets/icons/", $name, ".svg")))),*]
    };
}

const ICONS: &[(&str, &[u8])] = icons![
    "folder-open",
    "book-open",
    "wrench",
    "search",
    "panel-bottom",
    "panel-right",
    "file-code",
    "x",
    "list-tree",
    "braces",
    "layers",
    "binary",
    "shield-check",
    "triangle-alert",
    "hash",
    "package",
    "boxes",
    "file-text",
    "upload",
    "cpu",
    "download",
    "chevron-right",
    "info",
    "terminal",
    "copy",
    "check",
    "chevron-down",
    "windissect-mark",
];

/// The images the README shows (the logo and Elytra), under the paths it uses: release
/// archives ship the README but not `gui/assets`.
macro_rules! doc_images {
    ($($name:literal),* $(,)?) => {
        &[$((concat!("gui/assets/brand/", $name), include_bytes!(concat!("../assets/brand/", $name)))),*]
    };
}

const ELYTRA_WINTER_PNG: &[u8] = include_bytes!("../assets/brand/mascot/elytra-winter.png");

const DOC_IMAGES: &[(&str, &[u8])] = doc_images![
    "windissect-256.png",
    "mascot/elytra-idle.png",
    "mascot/elytra-wave.png",
    "mascot/elytra-happy.png",
    "mascot/elytra-wow.png",
    "mascot/elytra-sleep.png",
    "mascot/elytra-winter.png",
    "mascot/elytra-pixel.png",
];

/// A doc image that is not embedded (the demo GIF): read from beside the program, or
/// from the source tree above it in a development build. Only relative image paths
/// without `..` are looked up, so a doc cannot reach anything else on disk.
fn doc_image_from_disk(path: &str) -> Option<Vec<u8>> {
    const LIMIT: u64 = 8 * 1024 * 1024;
    let lower = path.to_ascii_lowercase();
    let image = [".png", ".gif", ".jpg", ".jpeg", ".svg", ".webp"]
        .iter()
        .any(|ext| lower.ends_with(ext));
    let relative = std::path::Path::new(path);
    if !image
        || relative.is_absolute()
        || relative
            .components()
            .any(|c| !matches!(c, std::path::Component::Normal(_)))
    {
        return None;
    }
    let exe = std::env::current_exe().ok()?;
    exe.ancestors()
        .skip(1)
        .take(4)
        .map(|dir| dir.join(relative))
        .find(|candidate| {
            candidate
                .metadata()
                .is_ok_and(|m| m.is_file() && m.len() <= LIMIT)
        })
        .and_then(|found| std::fs::read(found).ok())
}

/// The bytes for a doc's local image path: embedded, or from disk.
fn doc_image(path: &str) -> Option<Cow<'static, [u8]>> {
    if let Some((_, bytes)) = DOC_IMAGES.iter().find(|(p, _)| *p == path) {
        return Some(Cow::Borrowed(bytes));
    }
    doc_image_from_disk(path).map(Cow::Owned)
}

fn base64(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(char::from(TABLE[((n >> (18 - 6 * i)) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

fn mime(path: &str) -> &'static str {
    let lower = path.to_ascii_lowercase();
    if lower.ends_with(".gif") {
        "image/gif"
    } else if lower.ends_with(".svg") {
        "image/svg+xml"
    } else if lower.ends_with(".jpg") || lower.ends_with(".jpeg") {
        "image/jpeg"
    } else if lower.ends_with(".webp") {
        "image/webp"
    } else {
        "image/png"
    }
}

/// A doc with its local images (`<img src="x.png">` and `![](x.png)`) written inline as
/// `data:` URLs: the text view loads any other image source over HTTP only, so a path
/// relative to the doc would show as an empty box.
pub fn inline_doc_images(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    loop {
        // The next image source: after `src="` or after `](` (both quote styles of src).
        let next = [("src=\"", '"'), ("src='", '\''), ("](", ')')]
            .iter()
            .filter_map(|(open, close)| rest.find(open).map(|at| (at, *open, *close)))
            .min_by_key(|(at, _, _)| *at);
        let Some((at, open, close)) = next else {
            out.push_str(rest);
            return out;
        };
        let start = at + open.len();
        out.push_str(&rest[..start]);
        rest = &rest[start..];
        let Some(end) = rest.find(close) else {
            continue;
        };
        let source = &rest[..end];
        let inlined = (!source.contains("://") && !source.starts_with("data:"))
            .then(|| doc_image(source))
            .flatten();
        match inlined {
            Some(bytes) => {
                out.push_str("data:");
                out.push_str(mime(source));
                out.push_str(";base64,");
                out.push_str(&base64(&bytes));
            }
            None => out.push_str(source),
        }
        rest = &rest[end..];
    }
}

pub struct Assets;

impl AssetSource for Assets {
    fn load(&self, path: &str) -> anyhow::Result<Option<Cow<'static, [u8]>>> {
        if let Some((_, bytes)) = ICONS.iter().find(|(p, _)| *p == path) {
            return Ok(Some(Cow::Borrowed(bytes)));
        }
        gpui_kit::assets::Assets.load(path)
    }

    fn list(&self, path: &str) -> anyhow::Result<Vec<SharedString>> {
        let mut out: Vec<SharedString> = ICONS
            .iter()
            .filter(|(p, _)| p.starts_with(path))
            .map(|(p, _)| SharedString::from(*p))
            .collect();
        out.extend(gpui_kit::assets::Assets.list(path)?);
        Ok(out)
    }
}

/// The embedded path of one of the icons above.
pub fn icon(name: &str) -> SharedString {
    SharedString::from(format!("windissect/{name}.svg"))
}

/// Winter Elytra as a full-colour image (GPUI `svg()` tints monochrome icons only).
pub fn elytra_winter() -> std::sync::Arc<gpui_kit::Image> {
    static IMAGE: std::sync::OnceLock<std::sync::Arc<gpui_kit::Image>> = std::sync::OnceLock::new();
    IMAGE
        .get_or_init(|| {
            std::sync::Arc::new(gpui_kit::Image::from_bytes(
                gpui_kit::ImageFormat::Png,
                ELYTRA_WINTER_PNG.to_vec(),
            ))
        })
        .clone()
}

#[cfg(test)]
mod tests {
    use super::{base64, inline_doc_images};

    #[test]
    fn encodes_base64() {
        assert_eq!(base64(b"Man"), "TWFu");
        assert_eq!(base64(b"Ma"), "TWE=");
        assert_eq!(base64(b"M"), "TQ==");
    }

    #[test]
    fn inlines_embedded_doc_images_only() {
        let doc = r#"<img src="gui/assets/brand/mascot/elytra-idle.png" width="96"> [link](docs/a.md) ![x](https://e.com/y.png)"#;
        let out = inline_doc_images(doc);
        assert!(
            out.contains(r#"src="data:image/png;base64,iVBOR"#),
            "{}",
            &out[..80]
        );
        assert!(out.contains("[link](docs/a.md)"));
        assert!(out.contains("(https://e.com/y.png)"));
        assert!(out.ends_with(")"));
    }
}

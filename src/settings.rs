//! Windissect's one settings file, shared by the CLI, the TUI, the GUI and the fleet:
//! `%APPDATA%\Windissect\settings.json` on Windows, `$XDG_CONFIG_HOME/Windissect/settings.json`
//! (or `~/.config/...`) elsewhere. It is plain JSON meant to be edited by hand as well as
//! through `windissect settings`, the TUI's Settings screen and the GUI's Settings page; every
//! one of them reads and writes it through this module (the GUI includes this file) or, for
//! the TUI and the fleet, through the schema `windissect settings schema --json` prints.
//! Keys this version does not know are kept on save.

use serde_json::{Map, Value, json};
use std::path::PathBuf;

/// Microsoft's public symbol server: tried after any configured server.
pub const MICROSOFT_SYMBOLS: &str = "https://msdl.microsoft.com/download/symbols";

/// The GUI's themes; "system" follows the OS's light or dark mode.
pub const THEMES: &[&str] = &[
    "dark",
    "light",
    "system",
    "midnight",
    "high-contrast",
    "mono",
];

/// How extract keeps decoded code: compact (function list only), with every instruction and
/// CFG edge, or the exhaustive pgressive inventory.
pub const EXTRACTIONS: &[&str] = &["compact", "retain-instructions", "pgressive"];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Bool,
    Text,
    /// A path to a file or folder.
    Path,
    /// A list of strings (JSON array; on the command line, comma-separated).
    List,
    /// One of a fixed set of words.
    Choice(&'static [&'static str]),
    /// A whole number in a range.
    Number(i64, i64),
}

pub struct Key {
    pub name: &'static str,
    pub kind: Kind,
    pub default: fn() -> Value,
    pub description: &'static str,
}

/// Every setting, in the order the CLI, TUI and GUI list them.
pub const KEYS: &[Key] = &[
    Key {
        name: "symbol_servers",
        kind: Kind::List,
        default: || json!([MICROSOFT_SYMBOLS]),
        description: "Symbol servers to fetch PDBs from, tried in order (Microsoft's is added last if missing). WINDISSECT_SYMBOL_SERVERS and _NT_SYMBOL_PATH's srv* entries come first.",
    },
    Key {
        name: "workspace",
        kind: Kind::Path,
        default: || Value::Null,
        description: "Folder the GUI and TUI write IR and generated output to (default: per-user data folder).",
    },
    Key {
        name: "extraction",
        kind: Kind::Choice(EXTRACTIONS),
        default: || json!("compact"),
        description: "How much decoded code extract keeps: compact (function list), retain-instructions (disassembly and xrefs; much larger) or pgressive (exhaustive).",
    },
    Key {
        name: "ida_path",
        kind: Kind::Path,
        default: || Value::Null,
        description: "IDA's idat executable for decompile (default: IDA_PATH, then PATH).",
    },
    Key {
        name: "update_check",
        kind: Kind::Bool,
        default: || json!(true),
        description: "Check GitHub for a newer release at most once a day (WINDISSECT_NO_UPDATE_CHECK also turns it off).",
    },
    Key {
        name: "theme",
        kind: Kind::Choice(THEMES),
        default: || json!("dark"),
        description: "GUI colour theme.",
    },
    Key {
        name: "font",
        kind: Kind::Text,
        default: || json!("Cascadia Mono"),
        description: "GUI font for code, names and addresses.",
    },
    Key {
        name: "font_size",
        kind: Kind::Number(9, 24),
        default: || json!(13),
        description: "GUI text size in points.",
    },
    Key {
        name: "discord_presence",
        kind: Kind::Bool,
        default: || json!(true),
        description: "Show \"Using Windissect\" as Discord presence while the GUI runs.",
    },
    Key {
        name: "discord_show_names",
        kind: Kind::Bool,
        default: || json!(false),
        description: "Include the module and class being analysed in Discord presence.",
    },
    Key {
        name: "winter",
        kind: Kind::Bool,
        default: || json!(true),
        description: "Show Winter Elytra and gentle falling snow in the desktop app.",
    },
];

pub fn key(name: &str) -> Option<&'static Key> {
    KEYS.iter().find(|k| k.name == name)
}

/// The per-user settings file, when the platform has a per-user config folder.
pub fn path() -> Option<PathBuf> {
    let root = if cfg!(windows) {
        std::env::var_os("APPDATA").map(PathBuf::from)
    } else {
        std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
    }?;
    Some(root.join("Windissect").join("settings.json"))
}

#[derive(Clone, Debug, Default)]
pub struct Settings {
    values: Map<String, Value>,
}

impl Settings {
    /// The saved settings; a missing file is all defaults. A file that is not a JSON object
    /// is an error, so a hand edit gone wrong is reported rather than silently replaced.
    pub fn load() -> Result<Self, String> {
        let Some(path) = path() else {
            return Ok(Self::default());
        };
        match std::fs::read_to_string(&path) {
            Ok(text) => match serde_json::from_str::<Value>(&text) {
                Ok(Value::Object(values)) => Ok(Self { values }),
                Ok(_) => Err(format!("{} is not a JSON object", path.display())),
                Err(e) => Err(format!("{} is not valid JSON: {e}", path.display())),
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(format!("reading {}: {e}", path.display())),
        }
    }

    /// Like `load`, falling back to defaults when the file cannot be read.
    pub fn load_or_default() -> Self {
        Self::load().unwrap_or_default()
    }

    /// Write the settings (pretty, keys in file order) through a temporary file, so a crash
    /// mid-write never leaves half a file.
    pub fn save(&self) -> Result<PathBuf, String> {
        let path =
            path().ok_or("no per-user settings folder (APPDATA, XDG_CONFIG_HOME or HOME)")?;
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| format!("creating {}: {e}", dir.display()))?;
        }
        let text = serde_json::to_string_pretty(&Value::Object(self.values.clone()))
            .map_err(|e| e.to_string())?;
        let tmp = path.with_extension(format!("json.{}", std::process::id()));
        std::fs::write(&tmp, text + "\n").map_err(|e| format!("writing {}: {e}", tmp.display()))?;
        std::fs::rename(&tmp, &path).map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            format!("replacing {}: {e}", path.display())
        })?;
        Ok(path)
    }

    /// The saved value, or the key's default when unset (null for no default).
    pub fn get(&self, name: &str) -> Value {
        if let Some(v) = self.values.get(name).filter(|v| !v.is_null()) {
            return v.clone();
        }
        key(name).map_or(Value::Null, |k| (k.default)())
    }

    pub fn is_set(&self, name: &str) -> bool {
        self.values.get(name).is_some_and(|v| !v.is_null())
    }

    pub fn bool(&self, name: &str) -> bool {
        self.get(name).as_bool().unwrap_or(false)
    }

    pub fn text(&self, name: &str) -> Option<String> {
        self.get(name)
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    }

    // Read by the GUI (font size), which includes this file; the CLI has no number setting.
    #[allow(dead_code)]
    pub fn number(&self, name: &str) -> Option<i64> {
        self.get(name).as_i64()
    }

    pub fn list(&self, name: &str) -> Vec<String> {
        self.get(name).as_array().map_or_else(Vec::new, |items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect()
        })
    }

    /// Set a known key from a JSON value, checked against its kind.
    pub fn set_value(&mut self, name: &str, value: Value) -> Result<(), String> {
        let k = key(name).ok_or_else(|| unknown(name))?;
        let ok = match (k.kind, &value) {
            (_, Value::Null)
            | (Kind::Bool, Value::Bool(_))
            | (Kind::Text | Kind::Path, Value::String(_)) => true,
            (Kind::List, Value::Array(items)) => items.iter().all(Value::is_string),
            (Kind::Choice(options), Value::String(s)) => options.contains(&s.as_str()),
            (Kind::Number(lo, hi), Value::Number(n)) => {
                n.as_i64().is_some_and(|n| n >= lo && n <= hi)
            }
            _ => false,
        };
        if !ok {
            return Err(format!("{name} takes {}", describe(k.kind)));
        }
        if value.is_null() {
            self.values.remove(name);
        } else {
            self.values.insert(name.to_string(), value);
        }
        Ok(())
    }

    /// Set a known key from command-line text: booleans as true/false/on/off/yes/no, lists
    /// comma-separated, numbers in decimal; an empty text resets the key.
    pub fn set_text(&mut self, name: &str, text: &str) -> Result<(), String> {
        let k = key(name).ok_or_else(|| unknown(name))?;
        let text = text.trim();
        if text.is_empty() {
            return self.set_value(name, Value::Null);
        }
        let value = match k.kind {
            Kind::Bool => match text.to_ascii_lowercase().as_str() {
                "true" | "on" | "yes" | "1" => json!(true),
                "false" | "off" | "no" | "0" => json!(false),
                _ => return Err(format!("{name} takes {}", describe(k.kind))),
            },
            Kind::List => Value::Array(
                text.split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(|s| json!(s))
                    .collect(),
            ),
            Kind::Number(..) => text
                .parse::<i64>()
                .map(|n| json!(n))
                .map_err(|_| format!("{name} takes {}", describe(k.kind)))?,
            Kind::Text | Kind::Path | Kind::Choice(_) => json!(text),
        };
        self.set_value(name, value)
    }

    pub fn reset(&mut self, name: &str) -> Result<(), String> {
        key(name).ok_or_else(|| unknown(name))?;
        self.values.remove(name);
        Ok(())
    }

    /// Keys in the file this version does not know (kept, and listed so typos show).
    pub fn unknown_keys(&self) -> Vec<String> {
        self.values
            .keys()
            .filter(|k| key(k).is_none() && !k.starts_with("discord_client"))
            .cloned()
            .collect()
    }

    /// The symbol servers to try, in order: `WINDISSECT_SYMBOL_SERVERS` (`;` or `,` separated),
    /// then the `srv*[cache*]https://...` entries of `_NT_SYMBOL_PATH`, then `symbol_servers`,
    /// with Microsoft's appended when absent. Only http(s) URLs; duplicates dropped.
    pub fn symbol_servers(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        let mut add = |url: &str| {
            let url = url.trim().trim_end_matches('/');
            let web = url.starts_with("https://") || url.starts_with("http://");
            if web && !out.iter().any(|u| u.eq_ignore_ascii_case(url)) {
                out.push(url.to_string());
            }
        };
        if let Ok(env) = std::env::var("WINDISSECT_SYMBOL_SERVERS") {
            env.split([';', ',']).for_each(&mut add);
        }
        if let Ok(nt) = std::env::var("_NT_SYMBOL_PATH") {
            for part in nt.split(';') {
                let lower = part.to_ascii_lowercase();
                if lower.starts_with("srv*") || lower.starts_with("symsrv*") {
                    part.split('*')
                        .filter(|p| p.contains("://"))
                        .for_each(&mut add);
                }
            }
        }
        for url in self.list("symbol_servers") {
            add(&url);
        }
        add(MICROSOFT_SYMBOLS);
        out
    }

    /// The schema and current values as JSON, for the TUI and the fleet.
    pub fn schema_json(&self) -> Value {
        Value::Array(
            KEYS.iter()
                .map(|k| {
                    let (kind, options, range) = match k.kind {
                        Kind::Bool => ("bool", Value::Null, Value::Null),
                        Kind::Text => ("text", Value::Null, Value::Null),
                        Kind::Path => ("path", Value::Null, Value::Null),
                        Kind::List => ("list", Value::Null, Value::Null),
                        Kind::Choice(o) => ("choice", json!(o), Value::Null),
                        Kind::Number(lo, hi) => ("number", Value::Null, json!([lo, hi])),
                    };
                    json!({
                        "name": k.name,
                        "kind": kind,
                        "options": options,
                        "range": range,
                        "default": (k.default)(),
                        "value": self.get(k.name),
                        "set": self.is_set(k.name),
                        "description": k.description,
                    })
                })
                .collect(),
        )
    }
}

fn unknown(name: &str) -> String {
    let names: Vec<&str> = KEYS.iter().map(|k| k.name).collect();
    format!("unknown setting {name}; settings are: {}", names.join(", "))
}

pub fn describe(kind: Kind) -> String {
    match kind {
        Kind::Bool => "true or false".into(),
        Kind::Text => "text".into(),
        Kind::Path => "a path".into(),
        Kind::List => "a comma-separated list".into(),
        Kind::Choice(options) => format!("one of {}", options.join(", ")),
        Kind::Number(lo, hi) => format!("a number from {lo} to {hi}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_are_checked_against_their_kind() {
        let mut s = Settings::default();
        s.set_text("update_check", "off").unwrap();
        assert!(!s.bool("update_check"));
        assert!(s.set_text("update_check", "maybe").is_err());
        s.set_text("theme", "midnight").unwrap();
        assert!(s.set_text("theme", "purple").is_err());
        s.set_text("font_size", "15").unwrap();
        assert!(s.set_text("font_size", "99").is_err());
        assert!(s.set_text("no_such_key", "x").is_err());
        s.set_text("theme", "").unwrap();
        assert_eq!(
            s.get("theme"),
            json!("dark"),
            "empty text resets to the default"
        );
    }

    #[test]
    fn symbol_servers_keep_order_and_end_with_microsoft() {
        let mut s = Settings::default();
        s.set_text(
            "symbol_servers",
            "https://symbols.example.com/, ftp://bad, https://msdl.microsoft.com/download/symbols",
        )
        .unwrap();
        let servers = s.symbol_servers();
        // Env vars may add servers ahead of these on a developer machine; the configured
        // ones keep their order and Microsoft's appears once, last among them.
        let ours: Vec<&String> = servers
            .iter()
            .filter(|u| u.contains("example.com") || u.contains("msdl"))
            .collect();
        assert_eq!(ours, ["https://symbols.example.com", MICROSOFT_SYMBOLS]);
        assert!(!servers.iter().any(|u| u.starts_with("ftp")));
    }

    #[test]
    fn unknown_keys_survive_and_are_reported() {
        let mut s = Settings {
            values: serde_json::from_str(r#"{"theme": "light", "custom_thing": 5}"#).unwrap(),
        };
        s.set_text("font", "Consolas").unwrap();
        assert_eq!(s.unknown_keys(), vec!["custom_thing".to_string()]);
        assert_eq!(s.values.get("custom_thing"), Some(&json!(5)));
    }

    #[test]
    fn winter_defaults_on_and_toggles() {
        let mut s = Settings::default();
        assert!(s.bool("winter"), "winter should default to true");
        s.set_text("winter", "off").unwrap();
        assert!(!s.bool("winter"));
        s.set_text("winter", "on").unwrap();
        assert!(s.bool("winter"));
        s.reset("winter").unwrap();
        assert!(s.bool("winter"));
    }
}

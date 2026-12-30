//! The "All commands" page's model: the CLI's own description of itself
//! (`windissect commands --json`) and turning a filled-in form back into arguments.
//! Nothing here is hand-listed, so a new CLI command shows up without a GUI change.

use std::collections::{HashMap, HashSet};

use serde::Deserialize;

#[derive(Deserialize, Clone, Debug)]
pub struct Schema {
    pub version: String,
    pub commands: Vec<Command>,
}

#[derive(Deserialize, Clone, Debug)]
pub struct Command {
    pub name: String,
    #[serde(default)]
    pub about: Option<String>,
    #[serde(default)]
    pub args: Vec<Arg>,
    #[serde(default)]
    pub subcommands: Vec<Command>,
}

#[derive(Deserialize, Clone, Debug)]
pub struct Arg {
    pub id: String,
    #[serde(default)]
    pub long: Option<String>,
    #[serde(default)]
    pub positional: bool,
    #[serde(default)]
    pub required: bool,
    #[serde(default)]
    pub flag: bool,
    #[serde(default)]
    pub multiple: bool,
    #[serde(default)]
    pub path: bool,
    #[serde(default)]
    pub default: Option<String>,
    #[serde(default)]
    pub choices: Vec<String>,
    #[serde(default)]
    pub help: Option<String>,
    #[serde(default)]
    pub value_name: Option<String>,
}

impl Arg {
    /// How the form shows it: a switch, a row of choices, or a text box.
    pub fn is_text(&self) -> bool {
        !self.flag && self.choices.is_empty()
    }

    /// The form label: the flag as typed on the command line, or the value name.
    pub fn label(&self) -> String {
        match (&self.long, self.positional) {
            (Some(long), false) => format!("--{long}"),
            _ => self
                .value_name
                .clone()
                .unwrap_or_else(|| self.id.to_ascii_uppercase()),
        }
    }
}

/// What the user has entered: text per argument id, chosen values, and switches turned on.
#[derive(Default, Clone, Debug)]
pub struct Form {
    pub text: HashMap<String, String>,
    pub choice: HashMap<String, String>,
    pub flags: HashSet<String>,
}

/// One value or a comma-separated list, for arguments that take several.
fn values(arg: &Arg, raw: &str) -> Vec<String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Vec::new();
    }
    if !arg.multiple {
        return vec![raw.to_string()];
    }
    raw.split(',')
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_string)
        .collect()
}

/// The command line for `command` (and its chosen `sub`command), or which required
/// arguments are still empty. Options come first, positionals after them in order,
/// behind `--` when one starts with a dash.
pub fn build(command: &Command, sub: Option<&Command>, form: &Form) -> Result<Vec<String>, String> {
    let mut args = vec![command.name.clone()];
    let target = match sub {
        Some(s) => {
            args.push(s.name.clone());
            s
        }
        None => command,
    };
    let mut positional = Vec::new();
    let mut missing = Vec::new();
    for arg in &target.args {
        if arg.flag {
            if form.flags.contains(&arg.id)
                && let Some(long) = &arg.long
            {
                args.push(format!("--{long}"));
            }
            continue;
        }
        let raw = if arg.choices.is_empty() {
            form.text.get(&arg.id).cloned().unwrap_or_default()
        } else {
            form.choice.get(&arg.id).cloned().unwrap_or_default()
        };
        let given = values(arg, &raw);
        if given.is_empty() {
            if arg.required {
                missing.push(arg.label());
            }
            continue;
        }
        if arg.positional {
            positional.extend(given);
            continue;
        }
        let Some(long) = &arg.long else {
            continue;
        };
        for value in given {
            args.push(format!("--{long}"));
            args.push(value);
        }
    }
    if !missing.is_empty() {
        return Err(format!("needs {}", missing.join(", ")));
    }
    if positional.iter().any(|p| p.starts_with('-')) {
        args.push("--".into());
    }
    args.extend(positional);
    Ok(args)
}

/// Quoted for showing, the way it would be typed.
pub fn display(args: &[String]) -> String {
    let mut line = String::from("windissect");
    for a in args {
        line.push(' ');
        if a.is_empty() || a.contains([' ', '"']) {
            line.push('"');
            line.push_str(&a.replace('"', "\\\""));
            line.push('"');
        } else {
            line.push_str(a);
        }
    }
    line
}

/// A value to start an argument with, from the module that is open: its IR for `--ir`,
/// the binary itself for the arguments that take one.
pub fn prefill(arg: &Arg, ir: Option<&str>, binary: Option<&str>) -> Option<String> {
    match arg.id.as_str() {
        "ir" | "old" => ir.map(str::to_string),
        "binary" | "dll" | "target" | "files" | "paths" => binary.map(str::to_string),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn schema() -> Schema {
        serde_json::from_str(
            r#"{"version":"1.5.0","commands":[
              {"name":"strings","about":"Search strings","args":[
                {"id":"binary","positional":true,"required":true,"path":true},
                {"id":"query","positional":true},
                {"id":"min_length","long":"min-length","default":"4"},
                {"id":"encoding","long":"encoding","choices":["all","ascii","utf16"],"default":"all"},
                {"id":"json","long":"json","flag":true}]},
              {"name":"syscalls","args":[
                {"id":"ir","long":"ir","required":true},
                {"id":"stubs","long":"stubs","multiple":true}]},
              {"name":"settings","subcommands":[
                {"name":"set","args":[{"id":"key","positional":true,"required":true},
                                      {"id":"value","positional":true,"required":true}]}]}]}"#,
        )
        .unwrap()
    }

    #[test]
    fn builds_options_then_positionals() {
        let s = schema();
        let mut form = Form::default();
        form.text.insert("binary".into(), r"C:\A B\x.dll".into());
        form.text.insert("query".into(), "Nt".into());
        form.choice.insert("encoding".into(), "utf16".into());
        form.flags.insert("json".into());
        let args = build(&s.commands[0], None, &form).unwrap();
        assert_eq!(
            args,
            [
                "strings",
                "--encoding",
                "utf16",
                "--json",
                r"C:\A B\x.dll",
                "Nt"
            ]
        );
        assert_eq!(
            display(&args),
            r#"windissect strings --encoding utf16 --json "C:\A B\x.dll" Nt"#
        );
    }

    #[test]
    fn reports_missing_required_arguments() {
        let s = schema();
        let err = build(&s.commands[0], None, &Form::default()).unwrap_err();
        assert!(err.contains("BINARY"), "{err}");
    }

    #[test]
    fn repeats_list_options_and_handles_subcommands() {
        let s = schema();
        let mut form = Form::default();
        form.text.insert("ir".into(), "nt.json".into());
        form.text
            .insert("stubs".into(), "ntdll.dll, win32u.dll".into());
        assert_eq!(
            build(&s.commands[1], None, &form).unwrap(),
            [
                "syscalls",
                "--ir",
                "nt.json",
                "--stubs",
                "ntdll.dll",
                "--stubs",
                "win32u.dll"
            ]
        );
        let settings = &s.commands[2];
        let mut form = Form::default();
        form.text.insert("key".into(), "font_size".into());
        form.text.insert("value".into(), "-1".into());
        assert_eq!(
            build(settings, Some(&settings.subcommands[0]), &form).unwrap(),
            ["settings", "set", "--", "font_size", "-1"]
        );
    }

    /// The real CLI's schema parses (set WINDISSECT_GUI_CLI to a built windissect).
    #[test]
    #[ignore = "needs a built CLI"]
    fn parses_the_real_schema() {
        let exe = std::env::var("WINDISSECT_GUI_CLI").unwrap();
        let out = std::process::Command::new(exe)
            .args(["commands", "--json"])
            .output()
            .unwrap();
        let s: Schema = serde_json::from_slice(&out.stdout).unwrap();
        assert!(s.commands.len() > 30);
    }
}

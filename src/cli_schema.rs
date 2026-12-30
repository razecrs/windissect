//! `windissect commands --json`: the CLI describing itself, straight from clap, so the GUI
//! and the TUI build their forms from the real commands and can never drift from them.

use clap::{ArgAction, Command};
use serde_json::{Value, json};

/// Every visible command (hidden ones, like the probe helper, are internal), in clap's order.
pub fn schema(cli: &Command) -> Value {
    let commands: Vec<Value> = cli
        .get_subcommands()
        .filter(|c| !c.is_hide_set())
        .map(command)
        .collect();
    json!({
        "version": env!("CARGO_PKG_VERSION"),
        "commands": commands,
    })
}

fn command(cmd: &Command) -> Value {
    let args: Vec<Value> = cmd
        .get_arguments()
        .filter(|a| !a.is_hide_set())
        .filter(|a| {
            !matches!(
                a.get_action(),
                ArgAction::Help | ArgAction::HelpShort | ArgAction::HelpLong | ArgAction::Version
            )
        })
        // The global --elevate belongs to the TUI launch, not to any command.
        .filter(|a| !a.is_global_set())
        .map(|a| {
            let positional = a.is_positional();
            let flag = matches!(
                a.get_action(),
                ArgAction::SetTrue | ArgAction::SetFalse | ArgAction::Count
            );
            let multiple = matches!(a.get_action(), ArgAction::Append)
                || a.get_num_args().is_some_and(|n| n.max_values() > 1);
            let defaults: Vec<String> = a
                .get_default_values()
                .iter()
                .map(|v| v.to_string_lossy().into_owned())
                .collect();
            let choices: Vec<String> = a
                .get_possible_values()
                .iter()
                .filter(|v| !v.is_hide_set())
                .map(|v| v.get_name().to_string())
                .collect();
            // A path argument, so front ends can offer a file or folder picker.
            let path = !flag
                && a.get_value_parser().type_id()
                    == clap::builder::ValueParser::path_buf().type_id();
            json!({
                "id": a.get_id().as_str(),
                "path": path,
                "long": a.get_long(),
                "short": a.get_short().map(|c| c.to_string()),
                "positional": positional,
                "required": a.is_required_set(),
                "flag": flag,
                "multiple": multiple,
                // Flags carry clap's implicit "false"; that is no default worth showing.
                "default": if flag { None } else { defaults.first().cloned() },
                "choices": choices,
                "help": a.get_help().map(ToString::to_string),
                "value_name": a
                    .get_value_names()
                    .and_then(|n| n.first())
                    .map(ToString::to_string),
            })
        })
        .collect();
    let subcommands: Vec<Value> = cmd
        .get_subcommands()
        .filter(|c| !c.is_hide_set())
        .map(command)
        .collect();
    json!({
        "name": cmd.get_name(),
        "about": cmd.get_about().map(ToString::to_string),
        "args": args,
        "subcommands": subcommands,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn describes_every_visible_command() {
        let cli = crate::Cli::command();
        let s = schema(&cli);
        let names: Vec<&str> = s["commands"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c["name"].as_str().unwrap())
            .collect();
        for want in [
            "extract", "verify", "syscalls", "settings", "update", "commands",
        ] {
            assert!(names.contains(&want), "missing {want}: {names:?}");
        }
        assert!(!names.contains(&"semantic-probe-helper"));
        let strings = s["commands"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == "strings")
            .unwrap();
        let encoding = strings["args"]
            .as_array()
            .unwrap()
            .iter()
            .find(|a| a["id"] == "encoding")
            .unwrap();
        assert_ne!(encoding["choices"].as_array().unwrap().len(), 0);
        assert_eq!(encoding["flag"], false);
        let json = strings["args"]
            .as_array()
            .unwrap()
            .iter()
            .find(|a| a["id"] == "json")
            .unwrap();
        assert_eq!(json["flag"], true);
        assert!(json["default"].is_null());
        assert_eq!(strings["args"][0]["id"], "binary");
        assert_eq!(strings["args"][0]["path"], true);
        assert_eq!(encoding["path"], false);
        for cmd_name in ["update", "rollback"] {
            let cmd = s["commands"]
                .as_array()
                .unwrap()
                .iter()
                .find(|c| c["name"] == cmd_name)
                .unwrap();
            assert!(
                cmd["args"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|a| a["id"] == "version"),
                "{cmd_name} should keep its version argument"
            );
        }
    }
}

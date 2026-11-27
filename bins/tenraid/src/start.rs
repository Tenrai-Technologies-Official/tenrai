use crate::cli::Cli;
use clap::{ArgAction, CommandFactory, FromArgMatches};
use std::ffi::OsString;

const RUN: &str = "run";
const AFTER_HELP: &str = "Without a command tenraid starts the node, as `tenraid run` does: on mainnet, with its data in the usual folder and the settings of node.json there.";

/// `tenraid` alone and `tenraid --peer ...` start the node.
pub(crate) fn parse(args: impl IntoIterator<Item = OsString>) -> Cli {
    let command = Cli::command().after_help(AFTER_HELP);
    let args = with_run(&command, args.into_iter().collect());
    let matches = command.get_matches_from(args);
    Cli::from_arg_matches(&matches).unwrap_or_else(|error| error.exit())
}

/// Fills in `run` when the first argument past the options every command takes is another
/// option, or nothing. A word stays as it is, so a mistyped command is still named as one.
fn with_run(command: &clap::Command, mut args: Vec<OsString>) -> Vec<OsString> {
    let first = args
        .get(past_shared_options(command, &args))
        .map(|argument| argument.to_string_lossy().into_owned());
    let starts_node = match first.as_deref() {
        None => true,
        Some("-h" | "--help" | "-V" | "--version") => false,
        Some(argument) => argument.starts_with('-'),
    };
    if starts_node {
        args.insert(1.min(args.len()), RUN.into());
    }
    args
}

fn past_shared_options(command: &clap::Command, args: &[OsString]) -> usize {
    let mut index = 1;
    while let Some(argument) = args.get(index).and_then(|argument| argument.to_str()) {
        let (name, inline_value) = match argument.split_once('=') {
            Some((name, _)) => (name, true),
            None => (argument, false),
        };
        let Some(shared) = command.get_arguments().find(|shared| {
            shared.is_global_set()
                && (shared
                    .get_long()
                    .is_some_and(|long| name == format!("--{long}"))
                    || shared
                        .get_short()
                        .is_some_and(|short| name == format!("-{short}")))
        }) else {
            break;
        };
        let takes_value = matches!(shared.get_action(), ArgAction::Set | ArgAction::Append);
        index += if takes_value && !inline_value { 2 } else { 1 };
    }
    index
}

#[cfg(test)]
#[path = "tests/start.rs"]
mod tests;

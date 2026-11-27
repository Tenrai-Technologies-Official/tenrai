use super::*;

fn filled(arguments: &[&str]) -> Vec<String> {
    let args = std::iter::once("tenraid")
        .chain(arguments.iter().copied())
        .map(OsString::from)
        .collect();
    with_run(&Cli::command(), args)
        .into_iter()
        .map(|argument| argument.into_string().unwrap())
        .collect()
}

#[test]
fn no_command_starts_the_node() {
    assert_eq!(filled(&[]), ["tenraid", "run"]);
    assert_eq!(
        filled(&["--network", "testnet"]),
        ["tenraid", "run", "--network", "testnet"]
    );
    assert_eq!(filled(&["-d"]), ["tenraid", "run", "-d"]);
    assert_eq!(
        filled(&["--log-file", "node.log", "--no-color"]),
        ["tenraid", "run", "--log-file", "node.log", "--no-color"]
    );
}

#[test]
fn a_named_command_stays_as_it_is() {
    for command in ["run", "init", "inspect", "genesis", "reset-db", "help"] {
        assert_eq!(filled(&[command]), ["tenraid", command]);
    }
    assert_eq!(
        filled(&["-d", "--log-file", "node.log", "inspect"]),
        ["tenraid", "-d", "--log-file", "node.log", "inspect"]
    );
    assert_eq!(
        filled(&["--log-file=node.log", "inspect"]),
        ["tenraid", "--log-file=node.log", "inspect"]
    );
}

#[test]
fn help_the_version_and_a_mistyped_command_are_not_a_start() {
    for argument in ["--help", "-h", "--version", "-V", "inspekt"] {
        assert_eq!(filled(&[argument]), ["tenraid", argument]);
    }
}

#[test]
fn the_filled_in_command_parses_like_run() {
    let command = Cli::command();
    for arguments in [vec![], vec!["--network", "development", "--dev-validator"]] {
        let args = std::iter::once("tenraid")
            .chain(arguments)
            .map(OsString::from)
            .collect();
        let matches = command
            .clone()
            .try_get_matches_from(with_run(&command, args))
            .unwrap();
        assert_eq!(matches.subcommand_name(), Some("run"));
    }
}

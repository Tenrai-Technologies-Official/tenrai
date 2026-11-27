use super::*;

fn file(label: &str, content: &str) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!(
        "tenrai-mining-config-{label}-{}.json",
        std::process::id()
    ));
    std::fs::write(&path, content).unwrap();
    path
}

#[test]
fn options_become_arguments_before_the_command_line() {
    let path = file(
        "merge",
        r#"{"listen": ["0.0.0.0:28720", "[::]:28720"], "autoban": true, "debug": false, "ban-time": 60}"#,
    );
    let merged = merge(
        vec!["bridge".into(), "--ban-time".into(), "90".into()],
        &path,
    )
    .unwrap();
    let merged: Vec<_> = merged.iter().map(|arg| arg.to_str().unwrap()).collect();
    assert_eq!(merged[0], "bridge");
    assert_eq!(merged[merged.len() - 2..], ["--ban-time", "90"]);
    assert!(merged.contains(&"--autoban") && !merged.contains(&"--debug"));
    let listen = merged.iter().filter(|arg| **arg == "--listen").count();
    assert_eq!(listen, 2);
    assert!(merged.windows(2).any(|pair| pair == ["--ban-time", "60"]));
    let _ = std::fs::remove_file(path);
}

#[test]
fn only_an_object_of_plain_values_is_a_config() {
    let list = file("list", r#"["not", "an", "object"]"#);
    assert!(matches!(file_args(&list), Err(ConfigError::Shape { .. })));
    let nested = file("nested", r#"{"listen": {"port": 28720}}"#);
    assert!(matches!(file_args(&nested), Err(ConfigError::Value { .. })));
    let broken = file("broken", "{");
    assert!(matches!(file_args(&broken), Err(ConfigError::Json { .. })));
    for path in [list, nested, broken] {
        let _ = std::fs::remove_file(path);
    }
}

#[test]
fn one_option_is_set_and_the_others_stay() {
    let path = file(
        "set",
        r#"{"mining-address": null, "threads": "4", "pool": false}"#,
    );
    set(&path, "mining-address", "dtrai1abc").unwrap();
    let saved: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(saved["mining-address"], "dtrai1abc");
    assert_eq!(saved["threads"], "4");
    assert_eq!(saved["pool"], false);
    let args = file_args(&path).unwrap();
    let args: Vec<_> = args.iter().map(|arg| arg.to_str().unwrap()).collect();
    assert!(
        args.windows(2)
            .any(|pair| pair == ["--mining-address", "dtrai1abc"])
    );
    let _ = std::fs::remove_file(&path);
    set(&path, "mining-address", "dtrai1new").unwrap();
    assert!(
        std::fs::read_to_string(&path)
            .unwrap()
            .contains("dtrai1new")
    );
    std::fs::write(&path, "[1]").unwrap();
    assert!(matches!(
        set(&path, "mining-address", "x"),
        Err(ConfigError::Shape { .. })
    ));
    let _ = std::fs::remove_file(path);
}

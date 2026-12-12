use super::*;

fn file(direct_io: &str) -> ConfigFile {
    serde_json::from_str(&format!(r#"{{"storage": {{"direct_io": "{direct_io}"}}}}"#)).unwrap()
}

fn direct_io(config: ConfigFile, choice: Option<DirectIoChoice>) -> DirectIoChoice {
    resolve_args(
        config,
        RunArgs {
            direct_io: choice,
            ..RunArgs::default()
        },
    )
    .unwrap()
    .direct_io
}

#[test]
fn a_node_without_a_setting_picks_direct_io_by_itself() {
    assert_eq!(direct_io(ConfigFile::default(), None), DirectIoChoice::Auto);
    assert_eq!(
        DirectIoChoice::Auto.background_io(),
        tenrai_node::BackgroundIo::Auto
    );
}

#[test]
fn node_json_sets_direct_io_and_the_command_line_overrides_it() {
    assert_eq!(direct_io(file("off"), None), DirectIoChoice::Off);
    assert_eq!(direct_io(file("on"), None), DirectIoChoice::On);
    assert_eq!(direct_io(file("auto"), None), DirectIoChoice::Auto);
    assert_eq!(
        direct_io(file("off"), Some(DirectIoChoice::On)),
        DirectIoChoice::On
    );
    assert_eq!(
        direct_io(file("on"), Some(DirectIoChoice::Off)),
        DirectIoChoice::Off
    );
    assert_eq!(
        DirectIoChoice::On.background_io(),
        tenrai_node::BackgroundIo::Direct
    );
    assert_eq!(
        DirectIoChoice::Off.background_io(),
        tenrai_node::BackgroundIo::Buffered
    );
}

#[test]
fn node_json_refuses_an_unknown_direct_io_value() {
    for value in [r#""yes""#, "true", r#""On""#] {
        let text = format!(r#"{{"storage": {{"direct_io": {value}}}}}"#);
        assert!(
            serde_json::from_str::<ConfigFile>(&text).is_err(),
            "{value} must not parse"
        );
    }
}

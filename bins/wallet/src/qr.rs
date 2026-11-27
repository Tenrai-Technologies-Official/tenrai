use qrcode::{Color, EcLevel, QrCode};
use std::io::IsTerminal;
use tenrai_mining::console;

const QUIET: usize = 4;
const BLACK_ON_WHITE: &str = "\x1b[30;107m";
const RESET: &str = "\x1b[0m";

/// Half blocks put two module rows on one line; fixed colours keep it readable in dark terminals.
pub(crate) fn lines(text: &str) -> Option<Vec<String>> {
    let code = QrCode::with_error_correction_level(text, EcLevel::M).ok()?;
    let width = code.width();
    let colors = code.to_colors();
    let size = width + 2 * QUIET;
    let dark = |x: usize, y: usize| {
        let module = |value: usize| value.checked_sub(QUIET).filter(|value| *value < width);
        matches!((module(x), module(y)), (Some(x), Some(y)) if colors[y * width + x] == Color::Dark)
    };
    Some(
        (0..size)
            .step_by(2)
            .map(|y| {
                let row = (0..size)
                    .map(|x| match (dark(x, y), dark(x, y + 1)) {
                        (true, true) => '█',
                        (true, false) => '▀',
                        (false, true) => '▄',
                        (false, false) => ' ',
                    })
                    .collect::<String>();
                format!("{BLACK_ON_WHITE}{row}{RESET}")
            })
            .collect(),
    )
}

/// Prints nothing unless stdout is a terminal that shows colours.
pub(crate) fn show(text: &str) {
    if !std::io::stdout().is_terminal() || !console::enable_ansi() {
        return;
    }
    for line in lines(text).unwrap_or_default() {
        println!("{line}");
    }
}

#[cfg(test)]
mod tests;

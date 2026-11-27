use anyhow::{Context, Result};
use std::{
    fmt,
    io::{self, Read, Write},
    str::FromStr,
};
use zeroize::Zeroizing;

const MAX_INPUT_BYTES: usize = 4_096;

/// Ends a dialog quietly: an empty required answer, or the end of input.
#[derive(Debug)]
pub(crate) enum Stop {
    Cancelled,
    Ended,
}

impl fmt::Display for Stop {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Cancelled => "cancelled",
            Self::Ended => "input ended",
        })
    }
}

impl std::error::Error for Stop {}

pub(crate) type Menu = [(&'static str, &'static str)];

fn read_raw() -> io::Result<Option<Zeroizing<Vec<u8>>>> {
    let mut input = io::stdin().lock();
    let mut bytes = Zeroizing::new(Vec::with_capacity(MAX_INPUT_BYTES));
    let mut one = [0_u8; 1];
    loop {
        match input.read(&mut one)? {
            0 if bytes.is_empty() => return Ok(None),
            0 => break,
            _ if one[0] == b'\n' => break,
            _ if bytes.len() == MAX_INPUT_BYTES => {
                while input.read(&mut one)? != 0 && one[0] != b'\n' {}
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("the answer is longer than {MAX_INPUT_BYTES} bytes"),
                ));
            }
            _ => bytes.push(one[0]),
        }
    }
    Ok(Some(bytes))
}

fn finish(raw: Option<Zeroizing<Vec<u8>>>) -> Result<Zeroizing<String>> {
    let Some(mut bytes) = raw else {
        return Err(Stop::Ended.into());
    };
    if bytes.last() == Some(&b'\r') {
        bytes.pop();
    }
    let text = std::str::from_utf8(&bytes).context("the answer must be UTF-8 text")?;
    Ok(Zeroizing::new(text.trim().to_owned()))
}

fn read_line() -> Result<Zeroizing<String>> {
    finish(read_raw()?)
}

fn show(label: &str, default: Option<&str>) -> Result<()> {
    match default {
        Some(value) => print!("{label} [{value}]: "),
        None => print!("{label}: "),
    }
    io::stdout().flush()?;
    Ok(())
}

pub(crate) fn optional(label: &str) -> Result<Option<String>> {
    show(label, None)?;
    let answer = read_line()?;
    Ok((!answer.is_empty()).then(|| answer.to_string()))
}

pub(crate) fn required(label: &str) -> Result<String> {
    optional(label)?.ok_or_else(|| Stop::Cancelled.into())
}

pub(crate) fn with_default(label: &str, default: &str) -> Result<String> {
    show(label, Some(default))?;
    let answer = read_line()?;
    Ok(if answer.is_empty() {
        default.to_owned()
    } else {
        answer.to_string()
    })
}

pub(crate) fn secret(label: &str) -> Result<Zeroizing<String>> {
    show(label, None)?;
    let raw = tenrai_platform::without_echo(read_raw);
    println!();
    finish(raw?)
}

pub(crate) fn number<T: FromStr>(label: &str, default: &str) -> Result<T> {
    loop {
        match with_default(label, default)?.parse() {
            Ok(value) => return Ok(value),
            Err(_) => println!("Enter a whole number."),
        }
    }
}

pub(crate) fn yes_no(question: &str, default: bool) -> Result<bool> {
    let hint = if default { "Y/n" } else { "y/N" };
    loop {
        print!("{question} [{hint}]: ");
        io::stdout().flush()?;
        match answer(&read_line()?, default) {
            Some(value) => return Ok(value),
            None => println!("Answer y or n."),
        }
    }
}

pub(crate) fn answer(text: &str, default: bool) -> Option<bool> {
    match text.to_ascii_lowercase().as_str() {
        "" => Some(default),
        "y" | "yes" => Some(true),
        "n" | "no" => Some(false),
        _ => None,
    }
}

pub(crate) fn confirm(question: &str) -> Result<bool> {
    yes_no(question, false)
}

pub(crate) fn pause(label: &str) -> Result<()> {
    print!("{label}");
    io::stdout().flush()?;
    read_line().map(|_| ())
}

pub(crate) fn choose(menu: &[(&'static str, &str)]) -> Result<&'static str> {
    pick(menu, None)
}

/// Enter takes `default`.
pub(crate) fn choose_or(
    menu: &[(&'static str, &str)],
    default: &'static str,
) -> Result<&'static str> {
    pick(menu, Some(default))
}

fn pick(menu: &[(&'static str, &str)], default: Option<&'static str>) -> Result<&'static str> {
    println!();
    for (key, label) in menu {
        println!("  {key:>2}  {label}");
    }
    loop {
        match default {
            Some(default) => print!("\nChoose [{default}]: "),
            None => print!("\nChoose: "),
        }
        io::stdout().flush()?;
        let choice = read_line()?;
        if choice.is_empty()
            && let Some(default) = default
        {
            return Ok(default);
        }
        if let Some((key, _)) = menu.iter().find(|(key, _)| *key == choice.as_str()) {
            return Ok(key);
        }
        println!("Enter one of the numbers above.");
    }
}

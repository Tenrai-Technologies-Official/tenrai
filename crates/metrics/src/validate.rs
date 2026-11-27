use std::collections::BTreeSet;

/// Checks a scrape the way Prometheus parses it and returns how many samples it holds: every
/// sample belongs to the family declared last, no family repeats, no series repeats.
pub fn validate(text: &str) -> Result<usize, String> {
    let mut families = BTreeSet::new();
    let mut series = BTreeSet::new();
    let mut current: Option<(String, String)> = None;
    let mut samples = 0;
    for (number, line) in text.lines().enumerate() {
        let fail = |why: &str| format!("line {}: {why}: {line}", number + 1);
        if let Some(rest) = line.strip_prefix("# HELP ") {
            let name = rest.split(' ').next().unwrap_or_default();
            if !valid_name(name) || !families.insert(name.to_owned()) {
                return Err(fail("bad or repeated family"));
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("# TYPE ") {
            let mut parts = rest.split(' ');
            let (Some(name), Some(kind), None) = (parts.next(), parts.next(), parts.next()) else {
                return Err(fail("bad type line"));
            };
            if !families.contains(name) || !["counter", "gauge", "histogram"].contains(&kind) {
                return Err(fail("type without help or of an unknown kind"));
            }
            current = Some((name.to_owned(), kind.to_owned()));
            continue;
        }
        let Some((family, kind)) = &current else {
            return Err(fail("sample before any family"));
        };
        let Some((head, value)) = line.rsplit_once(' ') else {
            return Err(fail("no value"));
        };
        if value.parse::<f64>().is_err() && !["NaN", "+Inf", "-Inf"].contains(&value) {
            return Err(fail("bad value"));
        }
        let (name, labels) = match head.split_once('{') {
            Some((name, labels)) => match labels.strip_suffix('}') {
                Some(labels) => (name, labels),
                None => return Err(fail("unclosed labels")),
            },
            None => (head, ""),
        };
        let belongs = name == family
            || (kind == "histogram"
                && ["_bucket", "_sum", "_count"]
                    .iter()
                    .any(|suffix| name.strip_suffix(suffix) == Some(family.as_str())));
        if !belongs {
            return Err(fail("sample outside its family"));
        }
        if !valid_labels(labels) {
            return Err(fail("bad labels"));
        }
        if !series.insert(head.to_owned()) {
            return Err(fail("repeated series"));
        }
        samples += 1;
    }
    Ok(samples)
}

fn valid_name(name: &str) -> bool {
    let mut characters = name.chars();
    characters
        .next()
        .is_some_and(|first| first.is_ascii_alphabetic() || first == '_' || first == ':')
        && characters.all(|character| character.is_ascii_alphanumeric() || "_:".contains(character))
}

fn valid_labels(mut labels: &str) -> bool {
    let mut keys = BTreeSet::new();
    while !labels.is_empty() {
        let Some((key, rest)) = labels.split_once("=\"") else {
            return false;
        };
        if !valid_name(key) || key.contains(':') || !keys.insert(key) {
            return false;
        }
        let mut escaped = false;
        let Some(end) = rest.char_indices().find_map(|(index, character)| {
            let closes = character == '"' && !escaped;
            escaped = character == '\\' && !escaped;
            closes.then_some(index)
        }) else {
            return false;
        };
        labels = &rest[end + 1..];
        if let Some(next) = labels.strip_prefix(',') {
            labels = next;
        } else if !labels.is_empty() {
            return false;
        }
    }
    true
}

//! Verifies that `bech32` is an optional dependency enabled solely by the
//! opt-in `bech32 = ["dep:bech32"]` feature (not in `default` or any other
//! feature), and that `hex` remains optional and not enabled by default or by
//! the ledger features (so `ViewingKey::from_hex` adds zero dependencies).
//!
//! Runs under all feature sets, including `--no-default-features`.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

/// Strips a `# ...` comment outside of single- or double-quoted TOML strings.
fn strip_comment(line: &str) -> &str {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;

    for (idx, ch) in line.char_indices() {
        if in_double {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
        } else if in_single {
            if ch == '\'' {
                in_single = false;
            }
        } else {
            match ch {
                '"' => in_double = true,
                '\'' => in_single = true,
                '#' => return &line[..idx],
                _ => {}
            }
        }
    }

    line
}

/// Counts net `open` minus `close` delimiters outside quoted strings.
fn delim_delta(text: &str, open: char, close: char) -> isize {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    let mut delta = 0isize;

    for ch in text.chars() {
        if in_double {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
        } else if in_single {
            if ch == '\'' {
                in_single = false;
            }
        } else {
            match ch {
                '"' => in_double = true,
                '\'' => in_single = true,
                c if c == open => delta += 1,
                c if c == close => delta -= 1,
                _ => {}
            }
        }
    }

    delta
}

/// Splits comma-separated items inside `[ ... ]` or `{ ... }`, respecting
/// quotes and nested brackets/braces.
fn split_csv(inner: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    let mut depth = 0usize;
    let mut start = 0usize;

    for (idx, ch) in inner.char_indices() {
        if in_double {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
        } else if in_single {
            if ch == '\'' {
                in_single = false;
            }
        } else {
            match ch {
                '"' => in_double = true,
                '\'' => in_single = true,
                '{' | '[' => depth += 1,
                '}' | ']' => depth = depth.saturating_sub(1),
                ',' if depth == 0 => {
                    parts.push(inner[start..idx].trim());
                    start = idx + 1;
                }
                _ => {}
            }
        }
    }

    let tail = inner[start..].trim();
    if !tail.is_empty() {
        parts.push(tail);
    }

    parts
}

fn parse_toml_string(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if let Some(inner) = trimmed.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        return Some(inner.to_string());
    }
    if let Some(inner) = trimmed
        .strip_prefix('\'')
        .and_then(|s| s.strip_suffix('\''))
    {
        return Some(inner.to_string());
    }
    None
}

fn parse_toml_key(raw: &str) -> &str {
    let trimmed = raw.trim();
    trimmed
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .or_else(|| {
            trimmed
                .strip_prefix('\'')
                .and_then(|s| s.strip_suffix('\''))
        })
        .unwrap_or(trimmed)
}

#[derive(Debug, Default)]
struct ParsedManifest {
    /// Dependency name -> `optional` flag under `[dependencies]`.
    deps_optional: BTreeMap<String, bool>,
    /// Feature name -> list of enabled items under `[features]`.
    features: BTreeMap<String, Vec<String>>,
}

fn parse_manifest(manifest: &str) -> Result<ParsedManifest, String> {
    enum Section {
        Other,
        Features,
        Dependencies,
        DependencyTable { key: String, optional: bool },
    }

    let mut section = Section::Other;
    let mut parsed = ParsedManifest::default();
    let mut pending: Option<(String, isize, char, char)> = None;

    let flush_subtable = |section: &mut Section, parsed: &mut ParsedManifest| {
        if let Section::DependencyTable { key, optional } =
            std::mem::replace(section, Section::Other)
        {
            parsed.deps_optional.insert(key, optional);
        }
    };

    for raw_line in manifest.lines() {
        let line = strip_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }

        if let Some((mut acc, mut depth, open, close)) = pending.take() {
            acc.push(' ');
            acc.push_str(line);
            depth += delim_delta(line, open, close);
            if depth <= 0 {
                match &section {
                    Section::Features => parse_feature_entry(&acc, &mut parsed)?,
                    Section::Dependencies => parse_dep_entry(&acc, &mut parsed)?,
                    _ => unreachable!(),
                }
            } else {
                pending = Some((acc, depth, open, close));
            }
            continue;
        }

        if let Some(header) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            flush_subtable(&mut section, &mut parsed);
            if header.starts_with('[') {
                continue;
            }
            let header = header.trim();
            if header == "features" {
                section = Section::Features;
            } else if header == "dependencies" {
                section = Section::Dependencies;
            } else if let Some(sub) = header.strip_prefix("dependencies.") {
                section = Section::DependencyTable {
                    key: parse_toml_key(sub).to_string(),
                    optional: false,
                };
            }
            continue;
        }

        match &mut section {
            Section::Other => {}
            Section::Features => {
                let delta = delim_delta(line, '[', ']');
                if delta > 0 {
                    pending = Some((line.to_string(), delta, '[', ']'));
                } else {
                    parse_feature_entry(line, &mut parsed)?;
                }
            }
            Section::Dependencies => {
                let delta = delim_delta(line, '{', '}');
                if delta > 0 {
                    pending = Some((line.to_string(), delta, '{', '}'));
                } else {
                    parse_dep_entry(line, &mut parsed)?;
                }
            }
            Section::DependencyTable { key, optional } => {
                let Some((field, value)) = line.split_once('=') else {
                    return Err(format!("malformed line in [dependencies.{key}]: {line}"));
                };
                if parse_toml_key(field) == "optional" {
                    *optional = value.trim() == "true";
                }
            }
        }
    }

    if let Some((unclosed, _, _, _)) = pending {
        return Err(format!("unclosed multiline entry: {unclosed}"));
    }
    flush_subtable(&mut section, &mut parsed);

    Ok(parsed)
}

fn parse_feature_entry(entry: &str, parsed: &mut ParsedManifest) -> Result<(), String> {
    let Some((raw_key, raw_value)) = entry.split_once('=') else {
        return Err(format!("malformed [features] entry: {entry}"));
    };
    let key = parse_toml_key(raw_key).to_string();
    let value = raw_value.trim();
    let Some(inner) = value.strip_prefix('[').and_then(|s| s.strip_suffix(']')) else {
        return Err(format!(
            "expected array for feature `{key}`, found: {value}"
        ));
    };
    let mut items = Vec::new();
    for item in split_csv(inner) {
        let Some(s) = parse_toml_string(item) else {
            return Err(format!(
                "expected string item in feature `{key}`, found: {item}"
            ));
        };
        items.push(s);
    }
    parsed.features.insert(key, items);
    Ok(())
}

fn parse_dep_entry(entry: &str, parsed: &mut ParsedManifest) -> Result<(), String> {
    let Some((raw_key, raw_value)) = entry.split_once('=') else {
        return Err(format!("malformed [dependencies] entry: {entry}"));
    };
    let key = parse_toml_key(raw_key).to_string();
    let value = raw_value.trim();

    if parse_toml_string(value).is_some() {
        parsed.deps_optional.insert(key, false);
        return Ok(());
    }

    if let Some(inner) = value.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
        let mut optional = false;
        for field in split_csv(inner) {
            let Some((f_key, f_val)) = field.split_once('=') else {
                return Err(format!(
                    "malformed inline field `{field}` for dependency `{key}`"
                ));
            };
            if parse_toml_key(f_key) == "optional" {
                optional = f_val.trim() == "true";
            }
        }
        parsed.deps_optional.insert(key, optional);
        return Ok(());
    }

    Err(format!(
        "unsupported [dependencies] value for `{key}`: {value}"
    ))
}

fn check_bech32_and_hex_isolation(manifest: &str) -> Result<(), Vec<String>> {
    let parsed = parse_manifest(manifest).map_err(|e| vec![e])?;
    let mut errors = Vec::new();

    match parsed.deps_optional.get("bech32") {
        Some(true) => {}
        Some(false) => errors.push("dependency `bech32` must be `optional = true`".into()),
        None => errors.push("dependency `bech32` is missing from [dependencies]".into()),
    }

    match parsed.deps_optional.get("hex") {
        Some(true) | None => {}
        Some(false) => errors.push(
            "dependency `hex` must remain optional (ViewingKey::from_hex must not add a mandatory hex dep)"
                .into(),
        ),
    }

    match parsed.features.get("bech32") {
        Some(items) if items == &["dep:bech32"] => {}
        Some(items) => errors.push(format!(
            "feature `bech32` must be `[\"dep:bech32\"]`, found {items:?}"
        )),
        None => errors.push("feature `bech32` is missing from [features]".into()),
    }

    for (feature, items) in &parsed.features {
        if feature != "bech32"
            && items
                .iter()
                .any(|item| item == "bech32" || item == "dep:bech32" || item.starts_with("bech32/"))
        {
            errors.push(format!(
                "feature `{feature}` must not enable `bech32` (found {items:?})"
            ));
        }

        if matches!(feature.as_str(), "default" | "ledger-8" | "ledger-9")
            && items
                .iter()
                .any(|item| item == "hex" || item == "dep:hex" || item.starts_with("hex/"))
        {
            errors.push(format!(
                "feature `{feature}` must not enable `hex` (found {items:?})"
            ));
        }
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

#[test]
fn cargo_toml_isolates_bech32_and_keeps_hex_optional() {
    let manifest_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
    let manifest = fs::read_to_string(&manifest_path)
        .unwrap_or_else(|err| panic!("failed to read {}: {err}", manifest_path.display()));

    if let Err(errs) = check_bech32_and_hex_isolation(&manifest) {
        panic!(
            "Cargo.toml failed bech32/hex feature isolation checks:\n- {}",
            errs.join("\n- ")
        );
    }
}

#[test]
fn manifest_checker_accepts_properly_isolated_manifest() {
    let good = r#"
[features]
default = ["ledger-8", "ledger-9"]
bech32 = ["dep:bech32"]
block = ["dep:hex"]
ledger-8 = ["dep:zeroize"]
ledger-9 = ["dep:zeroize"]

[dependencies]
bech32 = { version = "0.11", optional = true }
hex = { version = "0.4", optional = true }
zeroize = { version = "1", optional = true }
"#;
    assert_eq!(check_bech32_and_hex_isolation(good), Ok(()));
}

#[test]
fn manifest_checker_rejects_non_optional_bech32_or_default_feature_leak() {
    let mandatory_bech32 = r#"
[features]
default = ["ledger-8"]
bech32 = ["dep:bech32"]

[dependencies]
bech32 = "0.11"
"#;
    let errs = check_bech32_and_hex_isolation(mandatory_bech32).unwrap_err();
    assert!(
        errs.iter().any(|e| e.contains("optional = true")),
        "{errs:?}"
    );

    let default_enables_bech32 = r#"
[features]
default = ["ledger-8", "bech32"]
bech32 = ["dep:bech32"]

[dependencies]
bech32 = { version = "0.11", optional = true }
"#;
    let errs = check_bech32_and_hex_isolation(default_enables_bech32).unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("feature `default` must not enable `bech32`")),
        "{errs:?}"
    );

    let ledger_enables_hex = r#"
[features]
default = ["ledger-8"]
bech32 = ["dep:bech32"]
ledger-8 = ["dep:hex"]

[dependencies]
bech32 = { version = "0.11", optional = true }
hex = { version = "0.4", optional = true }
"#;
    let errs = check_bech32_and_hex_isolation(ledger_enables_hex).unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("feature `ledger-8` must not enable `hex`")),
        "{errs:?}"
    );
}

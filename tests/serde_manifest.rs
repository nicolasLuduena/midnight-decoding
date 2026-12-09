//! Verifies that the opt-in `serde` Cargo feature and dependency in `Cargo.toml`
//! stay strictly optional and off by default. Runs under all feature sets,
//! including `--no-default-features`.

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

/// Counts net delimiter depth (`open` minus `close`) outside quoted strings.
fn delimiter_delta(text: &str, open: char, close: char) -> isize {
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

/// Splits a comma-separated list inside `{ ... }` or `[ ... ]`, respecting
/// quoted strings and nested braces/brackets.
fn split_top_level(inner: &str) -> Vec<&str> {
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

/// Parses a single- or double-quoted TOML string literal.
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

/// Parses a TOML boolean literal.
fn parse_toml_bool(raw: &str) -> Option<bool> {
    match raw.trim() {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

/// Parses a TOML array of string literals (`["a", "b"]`).
fn parse_toml_string_array(raw: &str) -> Result<Vec<String>, String> {
    let trimmed = raw.trim();
    let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) else {
        return Err(format!("expected TOML array, found `{trimmed}`"));
    };

    let mut items = Vec::new();
    for entry in split_top_level(inner) {
        if entry.is_empty() {
            continue;
        }
        let Some(value) = parse_toml_string(entry) else {
            return Err(format!("expected string element in array, found `{entry}`"));
        };
        items.push(value);
    }

    Ok(items)
}

/// Strips optional quotes around a TOML key name.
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

#[derive(Debug, Clone, PartialEq, Eq)]
struct DependencySpec {
    key: String,
    package: Option<String>,
    optional: bool,
    features: Vec<String>,
}

impl DependencySpec {
    fn is_serde(&self) -> bool {
        self.key == "serde" || self.package.as_deref() == Some("serde")
    }
}

#[derive(Debug, Default)]
struct ParsedManifest {
    dependencies: Vec<DependencySpec>,
    features: BTreeMap<String, Vec<String>>,
}

/// Parses `[dependencies]` (including `[dependencies.<name>]` sub-tables) and
/// `[features]` from a `Cargo.toml` string.
fn parse_manifest(manifest: &str) -> Result<ParsedManifest, String> {
    enum Section {
        Other,
        Dependencies,
        DependencyTable(DependencySpec),
        Features,
    }

    enum Pending {
        DependencyInline(String, isize),
        FeatureArray(String, isize),
        DependencyFeaturesArray(String, isize),
    }

    let mut section = Section::Other;
    let mut parsed = ParsedManifest::default();
    let mut pending: Option<Pending> = None;

    let flush_subtable = |section: &mut Section, deps: &mut Vec<DependencySpec>| {
        if let Section::DependencyTable(spec) = std::mem::replace(section, Section::Other) {
            deps.push(spec);
        }
    };

    for raw_line in manifest.lines() {
        let line = strip_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }

        if let Some(state) = pending.take() {
            match state {
                Pending::DependencyInline(mut acc, mut depth) => {
                    acc.push(' ');
                    acc.push_str(line);
                    depth += delimiter_delta(line, '{', '}');
                    if depth <= 0 {
                        parsed.dependencies.push(parse_dependency_entry(&acc)?);
                    } else {
                        pending = Some(Pending::DependencyInline(acc, depth));
                    }
                }
                Pending::FeatureArray(mut acc, mut depth) => {
                    acc.push(' ');
                    acc.push_str(line);
                    depth += delimiter_delta(line, '[', ']');
                    if depth <= 0 {
                        let (k, v) = parse_feature_entry(&acc)?;
                        parsed.features.insert(k, v);
                    } else {
                        pending = Some(Pending::FeatureArray(acc, depth));
                    }
                }
                Pending::DependencyFeaturesArray(mut acc, mut depth) => {
                    acc.push(' ');
                    acc.push_str(line);
                    depth += delimiter_delta(line, '[', ']');
                    if depth <= 0 {
                        if let Section::DependencyTable(spec) = &mut section {
                            spec.features = parse_toml_string_array(&acc)?;
                        }
                    } else {
                        pending = Some(Pending::DependencyFeaturesArray(acc, depth));
                    }
                }
            }
            continue;
        }

        if let Some(header) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            if header.starts_with('[') {
                flush_subtable(&mut section, &mut parsed.dependencies);
                continue;
            }
            flush_subtable(&mut section, &mut parsed.dependencies);

            let header = header.trim();
            if header == "dependencies" {
                section = Section::Dependencies;
            } else if header == "features" {
                section = Section::Features;
            } else if let Some(sub) = header.strip_prefix("dependencies.") {
                let key = parse_toml_key(sub).to_string();
                section = Section::DependencyTable(DependencySpec {
                    key,
                    package: None,
                    optional: false,
                    features: Vec::new(),
                });
            }
            continue;
        }

        match &mut section {
            Section::Other => {}
            Section::Dependencies => {
                let delta = delimiter_delta(line, '{', '}');
                if delta > 0 {
                    pending = Some(Pending::DependencyInline(line.to_string(), delta));
                } else {
                    parsed.dependencies.push(parse_dependency_entry(line)?);
                }
            }
            Section::DependencyTable(spec) => {
                let Some((field, value)) = line.split_once('=') else {
                    return Err(format!(
                        "malformed line in [dependencies.{}]: {line}",
                        spec.key
                    ));
                };
                match parse_toml_key(field) {
                    "package" => spec.package = parse_toml_string(value),
                    "optional" => {
                        spec.optional = parse_toml_bool(value).ok_or_else(|| {
                            format!(
                                "invalid `optional` boolean in [dependencies.{}]: {value}",
                                spec.key
                            )
                        })?;
                    }
                    "features" => {
                        let trimmed = value.trim();
                        let delta = delimiter_delta(trimmed, '[', ']');
                        if delta > 0 {
                            pending =
                                Some(Pending::DependencyFeaturesArray(trimmed.to_string(), delta));
                        } else {
                            spec.features = parse_toml_string_array(trimmed)?;
                        }
                    }
                    _ => {}
                }
            }
            Section::Features => {
                let delta = delimiter_delta(line, '[', ']');
                if delta > 0 {
                    pending = Some(Pending::FeatureArray(line.to_string(), delta));
                } else {
                    let (k, v) = parse_feature_entry(line)?;
                    parsed.features.insert(k, v);
                }
            }
        }
    }

    if pending.is_some() {
        return Err("unclosed inline table or array in Cargo.toml".into());
    }
    flush_subtable(&mut section, &mut parsed.dependencies);

    Ok(parsed)
}

fn parse_feature_entry(entry: &str) -> Result<(String, Vec<String>), String> {
    let Some((raw_key, raw_value)) = entry.split_once('=') else {
        return Err(format!("malformed [features] entry: {entry}"));
    };
    let key = parse_toml_key(raw_key).to_string();
    let values = parse_toml_string_array(raw_value)?;
    Ok((key, values))
}

fn parse_dependency_entry(entry: &str) -> Result<DependencySpec, String> {
    let Some((raw_key, raw_value)) = entry.split_once('=') else {
        return Err(format!("malformed [dependencies] entry: {entry}"));
    };
    let key = parse_toml_key(raw_key).to_string();
    let value = raw_value.trim();

    if parse_toml_string(value).is_some() {
        return Ok(DependencySpec {
            key,
            package: None,
            optional: false,
            features: Vec::new(),
        });
    }

    if let Some(inner) = value.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
        let mut package = None;
        let mut optional = false;
        let mut features = Vec::new();
        for field in split_top_level(inner) {
            let Some((f_key, f_val)) = field.split_once('=') else {
                return Err(format!(
                    "malformed inline table field `{field}` for dependency `{key}`"
                ));
            };
            match parse_toml_key(f_key) {
                "package" => package = parse_toml_string(f_val),
                "optional" => {
                    optional = parse_toml_bool(f_val).ok_or_else(|| {
                        format!("invalid `optional` boolean for `{key}`: {f_val}")
                    })?;
                }
                "features" => features = parse_toml_string_array(f_val)?,
                _ => {}
            }
        }
        return Ok(DependencySpec {
            key,
            package,
            optional,
            features,
        });
    }

    Err(format!(
        "unsupported [dependencies] value for `{key}`: {value}"
    ))
}

/// Validates all manifest invariants for the opt-in `serde` feature.
fn check_serde_manifest(manifest: &str) -> Result<(), Vec<String>> {
    let parsed = parse_manifest(manifest).map_err(|err| vec![err])?;
    let mut errors = Vec::new();

    // 1. No non-optional dependency may be `serde`.
    for dep in parsed.dependencies.iter().filter(|d| d.is_serde()) {
        if !dep.optional {
            errors.push(format!(
                "dependency `{}` must be `optional = true` so default and --no-default-features builds pull zero serde deps",
                dep.key
            ));
        }
    }

    // 2. An optional `serde` dependency with the `derive` feature must exist.
    match parsed.dependencies.iter().find(|d| d.key == "serde") {
        None => errors.push("missing optional `serde` dependency under [dependencies]".into()),
        Some(dep) => {
            if !dep.optional {
                errors.push("`serde` dependency must set `optional = true`".into());
            }
            if !dep.features.iter().any(|f| f == "derive") {
                errors.push(format!(
                    "`serde` dependency must enable the `derive` feature, found {:?}",
                    dep.features
                ));
            }
        }
    }

    // 3. `[features]` must define `serde = ["dep:serde"]`.
    match parsed.features.get("serde") {
        None => errors.push("missing `serde = [\"dep:serde\"]` entry under [features]".into()),
        Some(entries) if entries.as_slice() != ["dep:serde"] => errors.push(format!(
            "[features].serde must be `[\"dep:serde\"]`, found {entries:?}"
        )),
        Some(_) => {}
    }

    // 4. `default` (and every feature enabled by `default`) must not pull in `serde`.
    if let Some(default_features) = parsed.features.get("default") {
        for entry in default_features {
            if references_serde(entry) {
                errors.push(format!(
                    "[features].default must not contain serde, found `{entry}`"
                ));
            }
            if let Some(transitive) = parsed.features.get(entry) {
                for item in transitive {
                    if references_serde(item) {
                        errors.push(format!(
                            "default-enabled feature `{entry}` must not enable serde, found `{item}`"
                        ));
                    }
                }
            }
        }
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

fn references_serde(feature_entry: &str) -> bool {
    feature_entry == "serde"
        || feature_entry == "dep:serde"
        || feature_entry.starts_with("serde/")
        || feature_entry.starts_with("serde?/")
}

#[test]
fn cargo_toml_declares_opt_in_serde_feature_and_optional_dependency() {
    let manifest_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
    let manifest = fs::read_to_string(&manifest_path)
        .unwrap_or_else(|err| panic!("failed to read {}: {err}", manifest_path.display()));

    check_serde_manifest(&manifest).unwrap_or_else(|errs| {
        panic!(
            "Cargo.toml violates opt-in serde requirements:\n- {}",
            errs.join("\n- ")
        )
    });
}

#[test]
fn manifest_checker_rejects_non_optional_or_default_enabled_serde() {
    let non_optional = r#"
[features]
default = ["ledger-8", "ledger-9"]
serde = ["dep:serde"]

[dependencies]
serde = { version = "1", features = ["derive"] }
"#;
    assert!(check_serde_manifest(non_optional).is_err());

    let missing_derive = r#"
[features]
default = ["ledger-8", "ledger-9"]
serde = ["dep:serde"]

[dependencies]
serde = { version = "1", optional = true }
"#;
    assert!(check_serde_manifest(missing_derive).is_err());

    let in_default = r#"
[features]
default = ["ledger-8", "ledger-9", "serde"]
serde = ["dep:serde"]

[dependencies]
serde = { version = "1", features = ["derive"], optional = true }
"#;
    assert!(check_serde_manifest(in_default).is_err());

    let wrong_feature_target = r#"
[features]
default = ["ledger-8", "ledger-9"]
serde = ["serde/derive"]

[dependencies]
serde = { version = "1", features = ["derive"], optional = true }
"#;
    assert!(check_serde_manifest(wrong_feature_target).is_err());

    let alias_non_optional = r#"
[features]
default = ["ledger-8", "ledger-9"]
serde = ["dep:serde"]

[dependencies]
serde = { version = "1", features = ["derive"], optional = true }
serde-alias = { package = "serde", version = "1" }
"#;
    assert!(check_serde_manifest(alias_non_optional).is_err());
}

#[test]
fn manifest_checker_accepts_valid_inline_and_subtable_manifests() {
    let inline = r#"
[features]
default = ["ledger-8", "ledger-9"]
serde = ["dep:serde"]
ledger-8 = ["dep:zeroize"]
ledger-9 = ["dep:zeroize"]

[dependencies]
serde = { version = "1", features = ["derive"], optional = true }
sha2 = "0.11"
"#;
    check_serde_manifest(inline).unwrap();

    let subtable = r#"
[features]
default = ["ledger-8"]
serde = [
    "dep:serde",
]

[dependencies.serde]
version = "1"
optional = true
features = [
    "derive",
]
"#;
    check_serde_manifest(subtable).unwrap();
}

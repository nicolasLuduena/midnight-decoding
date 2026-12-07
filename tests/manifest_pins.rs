//! Verifies that every `midnight-*` dependency in `Cargo.toml` is pinned to an
//! exact `=x.y.z` version so upstream serialization layouts cannot drift
//! silently. Runs under all feature sets, including `--no-default-features`.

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

/// Counts net `{` minus `}` brace depth outside quoted strings.
fn brace_delta(text: &str) -> isize {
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
                '{' => delta += 1,
                '}' => delta -= 1,
                _ => {}
            }
        }
    }

    delta
}

/// Splits a comma-separated list of `key = value` pairs inside `{ ... }`,
/// respecting quoted strings and nested braces/brackets.
fn split_inline_entries(inner: &str) -> Vec<&str> {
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

/// Returns `true` iff `req` is a single exact SemVer pin of the form `=x.y.z`
/// (optionally followed by `-prerelease` and/or `+build`).
fn is_exact_semver_pin(req: &str) -> bool {
    let Some(rest) = req.strip_prefix('=') else {
        return false;
    };
    if rest.is_empty() || rest.contains(',') || rest.bytes().any(|b| b.is_ascii_whitespace()) {
        return false;
    }

    let without_build = rest.split_once('+').map_or(rest, |(before, _)| before);
    let core = without_build
        .split_once('-')
        .map_or(without_build, |(before, _)| before);

    let mut parts = core.split('.');
    let (Some(major), Some(minor), Some(patch), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };

    [major, minor, patch]
        .into_iter()
        .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DependencySpec {
    key: String,
    package: Option<String>,
    version: Option<String>,
}

impl DependencySpec {
    fn is_midnight(&self) -> bool {
        self.key.starts_with("midnight-")
            || self
                .package
                .as_deref()
                .is_some_and(|pkg| pkg.starts_with("midnight-"))
    }
}

/// Extracts every dependency declared under `[dependencies]` (including
/// `[dependencies.<name>]` sub-tables) from a `Cargo.toml` string.
fn parse_dependencies_section(manifest: &str) -> Result<Vec<DependencySpec>, String> {
    enum Section {
        Other,
        Dependencies,
        DependencyTable(DependencySpec),
    }

    let mut section = Section::Other;
    let mut deps = Vec::new();
    let mut pending_entry: Option<String> = None;
    let mut pending_braces = 0isize;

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

        if let Some(ref mut acc) = pending_entry {
            acc.push(' ');
            acc.push_str(line);
            pending_braces += brace_delta(line);
            if pending_braces <= 0 {
                let complete = pending_entry.take().unwrap();
                deps.push(parse_dependency_entry(&complete)?);
            }
            continue;
        }

        if let Some(header) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            // Skip array-of-tables headers like `[[bin]]`.
            if header.starts_with('[') {
                flush_subtable(&mut section, &mut deps);
                continue;
            }
            flush_subtable(&mut section, &mut deps);

            let header = header.trim();
            if header == "dependencies" {
                section = Section::Dependencies;
            } else if let Some(sub) = header.strip_prefix("dependencies.") {
                let key = parse_toml_key(sub).to_string();
                section = Section::DependencyTable(DependencySpec {
                    key,
                    package: None,
                    version: None,
                });
            }
            continue;
        }

        match &mut section {
            Section::Other => {}
            Section::Dependencies => {
                let delta = brace_delta(line);
                if delta > 0 {
                    pending_entry = Some(line.to_string());
                    pending_braces = delta;
                } else {
                    deps.push(parse_dependency_entry(line)?);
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
                    "version" => spec.version = parse_toml_string(value),
                    "package" => spec.package = parse_toml_string(value),
                    _ => {}
                }
            }
        }
    }

    if let Some(unclosed) = pending_entry {
        return Err(format!(
            "unclosed inline table in [dependencies]: {unclosed}"
        ));
    }
    flush_subtable(&mut section, &mut deps);

    Ok(deps)
}

fn parse_dependency_entry(entry: &str) -> Result<DependencySpec, String> {
    let Some((raw_key, raw_value)) = entry.split_once('=') else {
        return Err(format!("malformed [dependencies] entry: {entry}"));
    };
    let key = parse_toml_key(raw_key).to_string();
    let value = raw_value.trim();

    if let Some(ver) = parse_toml_string(value) {
        return Ok(DependencySpec {
            key,
            package: None,
            version: Some(ver),
        });
    }

    if let Some(inner) = value.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
        let mut package = None;
        let mut version = None;
        for field in split_inline_entries(inner) {
            let Some((f_key, f_val)) = field.split_once('=') else {
                return Err(format!(
                    "malformed inline table field `{field}` for dependency `{key}`"
                ));
            };
            match parse_toml_key(f_key) {
                "version" => version = parse_toml_string(f_val),
                "package" => package = parse_toml_string(f_val),
                _ => {}
            }
        }
        return Ok(DependencySpec {
            key,
            package,
            version,
        });
    }

    Err(format!(
        "unsupported [dependencies] value for `{key}`: {value}"
    ))
}

/// Checks that every `midnight-*` dependency under `[dependencies]` pins an
/// exact `=x.y.z` version, returning `(key, version)` pairs on success or a
/// list of violation messages on failure.
fn check_manifest_midnight_pins(manifest: &str) -> Result<Vec<(String, String)>, Vec<String>> {
    let deps = parse_dependencies_section(manifest).map_err(|err| vec![err])?;
    let mut pinned = Vec::new();
    let mut errors = Vec::new();

    for dep in deps.into_iter().filter(DependencySpec::is_midnight) {
        match dep.version {
            Some(ver) if is_exact_semver_pin(&ver) => pinned.push((dep.key, ver)),
            Some(ver) => errors.push(format!(
                "dependency `{}` must use an exact `=x.y.z` version pin, found `{ver}`",
                dep.key
            )),
            None => errors.push(format!(
                "dependency `{}` is missing an exact `=x.y.z` version pin",
                dep.key
            )),
        }
    }

    if errors.is_empty() {
        Ok(pinned)
    } else {
        Err(errors)
    }
}

#[test]
fn cargo_toml_pins_every_midnight_dependency_to_an_exact_version() {
    let manifest_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
    let manifest = fs::read_to_string(&manifest_path)
        .unwrap_or_else(|err| panic!("failed to read {}: {err}", manifest_path.display()));

    let pinned = check_manifest_midnight_pins(&manifest)
        .unwrap_or_else(|errs| panic!("unpinned midnight-* dependencies:\n{}", errs.join("\n")));

    assert!(
        !pinned.is_empty(),
        "expected at least one midnight-* dependency in Cargo.toml"
    );
    assert!(
        pinned.iter().any(|(k, _)| k == "midnight-ledger-v8"),
        "expected midnight-ledger-v8 in parsed dependencies: {pinned:?}"
    );
    assert!(
        pinned.iter().any(|(k, _)| k == "midnight-ledger-v9"),
        "expected midnight-ledger-v9 in parsed dependencies: {pinned:?}"
    );
}

#[test]
fn parser_rejects_unpinned_midnight_declarations() {
    let bad_versions = [
        "1.0.0",
        "^1.0.0",
        ">=1.0.0",
        "~1.0.0",
        "=1.0",
        "=1.0.0, <2.0.0",
        "==1.0.0",
        "*",
    ];

    for bad in bad_versions {
        // Inline string form.
        let inline_str = format!("[dependencies]\nsha2 = \"0.11\"\nmidnight-foo = \"{bad}\"\n");
        let errs = check_manifest_midnight_pins(&inline_str).unwrap_err();
        assert_eq!(errs.len(), 1, "inline string `{bad}`: {errs:?}");
        assert!(errs[0].contains("midnight-foo"), "{errs:?}");

        // Inline table form.
        let inline_table =
            format!("[dependencies]\nmidnight-bar = {{ version = \"{bad}\", optional = true }}\n");
        let errs = check_manifest_midnight_pins(&inline_table).unwrap_err();
        assert_eq!(errs.len(), 1, "inline table `{bad}`: {errs:?}");
        assert!(errs[0].contains("midnight-bar"), "{errs:?}");

        // Renamed package form (`package = "midnight-..."`).
        let renamed = format!(
            "[dependencies]\nledger-alias = {{ package = \"midnight-ledger\", version = \"{bad}\" }}\n"
        );
        let errs = check_manifest_midnight_pins(&renamed).unwrap_err();
        assert_eq!(errs.len(), 1, "renamed `{bad}`: {errs:?}");
        assert!(errs[0].contains("ledger-alias"), "{errs:?}");

        // Sub-table form (`[dependencies.midnight-baz]`).
        let subtable =
            format!("[dependencies.midnight-baz]\nversion = \"{bad}\"\noptional = true\n");
        let errs = check_manifest_midnight_pins(&subtable).unwrap_err();
        assert_eq!(errs.len(), 1, "sub-table `{bad}`: {errs:?}");
        assert!(errs[0].contains("midnight-baz"), "{errs:?}");
    }

    // Missing version altogether (e.g. path or git dependency).
    let missing = "[dependencies]\nmidnight-local = { path = \"../local\" }\n";
    let errs = check_manifest_midnight_pins(missing).unwrap_err();
    assert_eq!(errs.len(), 1, "{errs:?}");
    assert!(errs[0].contains("midnight-local"), "{errs:?}");
}

#[test]
fn parser_accepts_exact_pins_and_ignores_non_midnight_dependencies() {
    let manifest = r#"
[package]
name = "example"

[dependencies]
sha2 = "0.11"
thiserror = "^2"
midnight-inline = "=1.2.3" # comment with { and =
midnight-table = { version = "=4.5.6", optional = true, default-features = false }
midnight-multiline = {
    package = "midnight-ledger",
    version = "=8.1.3-rc.1",
    optional = true,
}

[dependencies.midnight-subtable]
version = "=3.0.1"
optional = true

[dev-dependencies]
midnight-dev-tool = "0.1"
"#;

    let pinned = check_manifest_midnight_pins(manifest).unwrap();
    assert_eq!(
        pinned,
        vec![
            ("midnight-inline".into(), "=1.2.3".into()),
            ("midnight-table".into(), "=4.5.6".into()),
            ("midnight-multiline".into(), "=8.1.3-rc.1".into()),
            ("midnight-subtable".into(), "=3.0.1".into()),
        ]
    );
}

//! Verifies that Ledger 9 and shared upstream crate pins match the canonical
//! `midnight-node` release (`node-2.1.101`, used by Mainnet and Preprod) across
//! `Cargo.toml`, `Cargo.lock`, and `README.md`, and that the upstream node
//! reference and intentional exclusion of `midnight-ledger-v9` `1.0.2` are
//! documented.
//!
//! Uses only `std` and runs under all feature sets, including
//! `--no-default-features`.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

const EXPECTED_NODE_TAG: &str = "node-2.1.101";
const EXCLUDED_LEDGER_V9_VERSION: &str = "1.0.2";
const CRATES_IO_SOURCE: &str = "registry+https://github.com/rust-lang/crates.io-index";

/// Canonical Ledger 9 and shared crate versions resolved from crates.io by
/// `midnight-node` tag `node-2.1.101` (commit
/// `86774edf8cc76345a5c3a4221f3fe80c094b1c33`).
const NODE_LEDGER_9_PINS: &[(&str, &str)] = &[
    // Shared crates (used by both ledger-8 and ledger-9).
    ("midnight-base-crypto", "1.1.1"),
    ("midnight-serialize", "1.2.1"),
    ("midnight-storage-core", "1.2.3"),
    // Ledger 9 crates.
    ("midnight-coin-structure", "3.0.1"),
    ("midnight-ledger-v9", "1.0.1"),
    ("midnight-onchain-runtime", "4.0.1"),
    ("midnight-onchain-state", "4.0.1"),
    ("midnight-onchain-vm", "4.0.1"),
    ("midnight-storage", "3.0.0"),
    ("midnight-transient-crypto", "3.0.1"),
    ("midnight-zswap", "9.0.1"),
];

#[derive(Debug, Clone, PartialEq, Eq)]
struct ManifestDep {
    version: Option<String>,
    package: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct LockPackage {
    name: String,
    version: String,
    source: Option<String>,
}

fn read_repo_file(rel_path: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(rel_path);
    fs::read_to_string(&path)
        .unwrap_or_else(|err| panic!("failed to read {}: {err}", path.display()))
}

/// Strips a `# ...` comment outside single- or double-quoted TOML strings.
fn strip_toml_comment(line: &str) -> &str {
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

fn unquote_toml_string(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    trimmed
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .or_else(|| {
            trimmed
                .strip_prefix('\'')
                .and_then(|s| s.strip_suffix('\''))
        })
        .map(str::to_string)
}

fn unquote_toml_key(raw: &str) -> &str {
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

fn parse_inline_dep(entry: &str) -> (String, ManifestDep) {
    let (raw_key, raw_val) = entry
        .split_once('=')
        .unwrap_or_else(|| panic!("malformed [dependencies] entry in Cargo.toml: `{entry}`"));
    let key = unquote_toml_key(raw_key).to_string();
    let val = raw_val.trim();

    if let Some(version) = unquote_toml_string(val) {
        return (
            key,
            ManifestDep {
                version: Some(version),
                package: None,
            },
        );
    }

    let mut version = None;
    let mut package = None;
    if let Some(inner) = val.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
        for field in inner.split(',') {
            let field = field.trim();
            if field.is_empty() {
                continue;
            }
            if let Some((f_key, f_val)) = field.split_once('=') {
                match unquote_toml_key(f_key) {
                    "version" => version = unquote_toml_string(f_val),
                    "package" => package = unquote_toml_string(f_val),
                    _ => {}
                }
            }
        }
    }

    (key, ManifestDep { version, package })
}

/// Parses `[dependencies]` (and `[dependencies.<key>]` sub-tables) from
/// `Cargo.toml`, keyed by the Cargo dependency key (e.g. `midnight-storage`,
/// distinct from `midnight-storage-v8`).
fn parse_cargo_toml_dependencies(manifest: &str) -> BTreeMap<String, ManifestDep> {
    enum Section {
        Other,
        Dependencies,
        SubTable(String, ManifestDep),
    }

    let mut section = Section::Other;
    let mut deps = BTreeMap::new();
    let mut pending_entry: Option<String> = None;
    let mut pending_braces = 0isize;

    let flush = |section: &mut Section, deps: &mut BTreeMap<String, ManifestDep>| {
        if let Section::SubTable(key, dep) = std::mem::replace(section, Section::Other) {
            deps.insert(key, dep);
        }
    };

    for raw_line in manifest.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }

        if let Some(ref mut acc) = pending_entry {
            acc.push(' ');
            acc.push_str(line);
            pending_braces += brace_delta(line);
            if pending_braces <= 0 {
                let complete = pending_entry.take().expect("pending entry present");
                let (key, dep) = parse_inline_dep(&complete);
                deps.insert(key, dep);
            }
            continue;
        }

        if let Some(header) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            flush(&mut section, &mut deps);
            if header.starts_with('[') {
                continue;
            }
            let header = header.trim();
            if header == "dependencies" {
                section = Section::Dependencies;
            } else if let Some(sub) = header.strip_prefix("dependencies.") {
                section = Section::SubTable(
                    unquote_toml_key(sub).to_string(),
                    ManifestDep {
                        version: None,
                        package: None,
                    },
                );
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
                    let (key, dep) = parse_inline_dep(line);
                    deps.insert(key, dep);
                }
            }
            Section::SubTable(_, dep) => {
                if let Some((f_key, f_val)) = line.split_once('=') {
                    match unquote_toml_key(f_key) {
                        "version" => dep.version = unquote_toml_string(f_val),
                        "package" => dep.package = unquote_toml_string(f_val),
                        _ => {}
                    }
                }
            }
        }
    }

    flush(&mut section, &mut deps);
    deps
}

/// Parses every `[[package]]` entry in `Cargo.lock`.
fn parse_cargo_lock_packages(lockfile: &str) -> Vec<LockPackage> {
    let mut packages = Vec::new();
    let mut in_package = false;
    let mut name: Option<String> = None;
    let mut version: Option<String> = None;
    let mut source: Option<String> = None;

    let flush = |in_package: &mut bool,
                 name: &mut Option<String>,
                 version: &mut Option<String>,
                 source: &mut Option<String>,
                 packages: &mut Vec<LockPackage>| {
        if *in_package {
            if let (Some(n), Some(v)) = (name.take(), version.take()) {
                packages.push(LockPackage {
                    name: n,
                    version: v,
                    source: source.take(),
                });
            } else {
                *name = None;
                *version = None;
                *source = None;
            }
            *in_package = false;
        }
    };

    for raw_line in lockfile.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line == "[[package]]" {
            flush(
                &mut in_package,
                &mut name,
                &mut version,
                &mut source,
                &mut packages,
            );
            in_package = true;
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            flush(
                &mut in_package,
                &mut name,
                &mut version,
                &mut source,
                &mut packages,
            );
            continue;
        }
        if !in_package {
            continue;
        }
        if let Some((key, val)) = line.split_once('=') {
            match key.trim() {
                "name" => name = unquote_toml_string(val),
                "version" => version = unquote_toml_string(val),
                "source" => source = unquote_toml_string(val),
                _ => {}
            }
        }
    }

    flush(
        &mut in_package,
        &mut name,
        &mut version,
        &mut source,
        &mut packages,
    );
    packages
}

/// Extracts markdown table rows as `(first_cell, remaining_cells)`, stripping
/// surrounding whitespace and inline-code backticks from each cell.
fn parse_readme_table_rows(readme: &str) -> Vec<(String, Vec<String>)> {
    let mut rows = Vec::new();

    for raw_line in readme.lines() {
        let line = raw_line.trim();
        let Some(inner) = line.strip_prefix('|').and_then(|s| s.strip_suffix('|')) else {
            continue;
        };

        let cells: Vec<String> = inner
            .split('|')
            .map(|cell| {
                let trimmed = cell.trim();
                trimmed
                    .strip_prefix('`')
                    .and_then(|s| s.strip_suffix('`'))
                    .unwrap_or(trimmed)
                    .trim()
                    .to_string()
            })
            .collect();

        if cells.len() < 2 {
            continue;
        }
        // Skip markdown alignment separator rows like `| --- | --- |`.
        if cells
            .iter()
            .all(|cell| !cell.is_empty() && cell.chars().all(|c| matches!(c, '-' | ':' | ' ')))
        {
            continue;
        }

        let mut iter = cells.into_iter();
        let first = iter.next().expect("row has at least two cells");
        rows.push((first, iter.collect()));
    }

    rows
}

/// Returns `true` if `needle` occurs in `text` without an ASCII digit
/// immediately before or after it (preventing partial version matches like
/// `1.0.20` or `node-2.1.1010`).
fn contains_version_token(text: &str, needle: &str) -> bool {
    let bytes = text.as_bytes();
    let mut search_start = 0;

    while let Some(rel_idx) = text[search_start..].find(needle) {
        let start = search_start + rel_idx;
        let end = start + needle.len();

        let prev_is_digit = start > 0 && bytes[start - 1].is_ascii_digit();
        let next_is_digit = end < bytes.len() && bytes[end].is_ascii_digit();
        if !prev_is_digit && !next_is_digit {
            return true;
        }

        search_start = start + 1;
    }

    false
}

#[test]
fn cargo_toml_pins_match_node_2_1_101() {
    let manifest = read_repo_file("Cargo.toml");
    let deps = parse_cargo_toml_dependencies(&manifest);

    for &(crate_name, expected_version) in NODE_LEDGER_9_PINS {
        let expected_pin = format!("={expected_version}");
        let dep = deps.get(crate_name).unwrap_or_else(|| {
            panic!(
                "Cargo.toml [dependencies] is missing Ledger 9 / shared dependency key `{crate_name}` \
                 (expected `{expected_pin}` to match {EXPECTED_NODE_TAG})"
            )
        });

        assert_eq!(
            dep.version.as_deref(),
            Some(expected_pin.as_str()),
            "Cargo.toml [dependencies] key `{crate_name}` must be pinned to `{expected_pin}` \
             to match {EXPECTED_NODE_TAG}, found `{:?}`",
            dep.version
        );

        if let Some(pkg) = dep.package.as_deref() {
            assert_eq!(
                pkg, crate_name,
                "Cargo.toml [dependencies] key `{crate_name}` unexpectedly renames package `{pkg}`"
            );
        }
    }
}

#[test]
fn cargo_lock_resolves_node_2_1_101_crates_from_crates_io() {
    let lockfile = read_repo_file("Cargo.lock");
    let packages = parse_cargo_lock_packages(&lockfile);

    for &(crate_name, expected_version) in NODE_LEDGER_9_PINS {
        let matching_by_name: Vec<&LockPackage> =
            packages.iter().filter(|p| p.name == crate_name).collect();

        let exact = matching_by_name
            .iter()
            .find(|p| p.version == expected_version)
            .unwrap_or_else(|| {
                panic!(
                    "Cargo.lock is missing [[package]] `{crate_name}` version `{expected_version}` \
                     required for {EXPECTED_NODE_TAG}; found entries: {matching_by_name:?}"
                )
            });

        assert_eq!(
            exact.source.as_deref(),
            Some(CRATES_IO_SOURCE),
            "Cargo.lock [[package]] `{crate_name}` `{expected_version}` must come from crates.io \
             (`{CRATES_IO_SOURCE}`), not git/path; found `{:?}`",
            exact.source
        );
    }

    // Adversarial check: guard against a silent `midnight-ledger-v9` 1.0.2 (or
    // any other version) slipping into Cargo.lock alongside 1.0.1.
    let ledger_v9_entries: Vec<&LockPackage> = packages
        .iter()
        .filter(|p| p.name == "midnight-ledger-v9")
        .collect();
    assert!(
        !ledger_v9_entries.is_empty(),
        "Cargo.lock must contain a [[package]] entry for `midnight-ledger-v9` `1.0.1`"
    );

    let unexpected_v9: Vec<&LockPackage> = ledger_v9_entries
        .into_iter()
        .filter(|p| p.version != "1.0.1")
        .collect();
    assert!(
        unexpected_v9.is_empty(),
        "Cargo.lock must contain NO `midnight-ledger-v9` package at any version other than `1.0.1` \
         (e.g. `{EXCLUDED_LEDGER_V9_VERSION}`), found: {unexpected_v9:?}"
    );
}

#[test]
fn readme_pin_tables_match_cargo_toml() {
    let manifest = read_repo_file("Cargo.toml");
    let deps = parse_cargo_toml_dependencies(&manifest);

    let readme = read_repo_file("README.md");
    let rows = parse_readme_table_rows(&readme);

    for &(crate_name, _) in NODE_LEDGER_9_PINS {
        let cargo_pin = deps
            .get(crate_name)
            .and_then(|dep| dep.version.as_deref())
            .unwrap_or_else(|| {
                panic!("Cargo.toml [dependencies] is missing version pin for `{crate_name}`")
            });

        let matching_rows: Vec<&Vec<String>> = rows
            .iter()
            .filter(|(first_cell, _)| first_cell == crate_name)
            .map(|(_, rest)| rest)
            .collect();

        assert_eq!(
            matching_rows.len(),
            1,
            "README.md pin tables must contain exactly one row for `{crate_name}` (matching Cargo.toml `{cargo_pin}`), \
             found {} rows: {matching_rows:?}",
            matching_rows.len()
        );

        let cells = matching_rows[0];
        assert!(
            cells.iter().any(|cell| cell == cargo_pin),
            "README.md pin table row for `{crate_name}` must list `{cargo_pin}` to match Cargo.toml; \
             found row cells: {cells:?}"
        );

        let conflicting_pins: Vec<&String> = cells
            .iter()
            .filter(|cell| cell.starts_with('=') && cell.as_str() != cargo_pin)
            .collect();
        assert!(
            conflicting_pins.is_empty(),
            "README.md pin table row for `{crate_name}` lists conflicting version pin(s) {conflicting_pins:?} \
             (Cargo.toml pins `{cargo_pin}`)"
        );
    }
}

#[test]
fn cargo_toml_and_readme_document_node_reference_and_excluded_1_0_2() {
    let manifest = read_repo_file("Cargo.toml");
    let readme = read_repo_file("README.md");

    let mut missing = Vec::new();

    if !contains_version_token(&manifest, EXPECTED_NODE_TAG) {
        missing.push(format!(
            "Cargo.toml does not cite upstream node tag `{EXPECTED_NODE_TAG}`"
        ));
    }
    if !contains_version_token(&manifest, EXCLUDED_LEDGER_V9_VERSION) {
        missing.push(format!(
            "Cargo.toml does not mention why `midnight-ledger-v9` `{EXCLUDED_LEDGER_V9_VERSION}` is not used"
        ));
    }
    if !contains_version_token(&readme, EXPECTED_NODE_TAG) {
        missing.push(format!(
            "README.md does not cite upstream node tag `{EXPECTED_NODE_TAG}`"
        ));
    }
    if !contains_version_token(&readme, EXCLUDED_LEDGER_V9_VERSION) {
        missing.push(format!(
            "README.md does not mention why `midnight-ledger-v9` `{EXCLUDED_LEDGER_V9_VERSION}` is not used"
        ));
    }

    assert!(
        missing.is_empty(),
        "missing upstream node pin documentation:\n- {}",
        missing.join("\n- ")
    );
}

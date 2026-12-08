//! Guards the provenance of the upstream Midnight crates and the README's
//! Ledger 8 pin table. Complements `node_pin_parity.rs`: a pin that matches
//! `node-2.1.101` by version but comes from a git repository, a local path, an
//! alternative registry or a `[patch]` override is not the crate the node
//! builds.

use std::fs;
use std::path::Path;

const CRATES_IO_SOURCE: &str = "registry+https://github.com/rust-lang/crates.io-index";

/// Workspace members, which Cargo.lock lists without a `source`.
const WORKSPACE_MEMBERS: [&str; 2] = ["midnight-decoding", "midnight-node"];

fn read_repo_file(rel_path: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(rel_path);
    fs::read_to_string(&path).unwrap_or_else(|e| panic!("reading {}: {e}", path.display()))
}

/// Yields `(section, line)` for every non-blank line outside comments, where
/// `section` is the most recent `[header]`.
fn toml_lines(text: &str) -> Vec<(String, String)> {
    let mut section = String::new();
    let mut out = Vec::new();
    for raw in text.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') {
            section = line.to_string();
        }
        out.push((section.clone(), line.to_string()));
    }
    out
}

/// One `[[package]]` entry of Cargo.lock: `(name, version, source)`.
fn lock_packages(lockfile: &str) -> Vec<(String, String, Option<String>)> {
    let mut packages = Vec::new();
    for block in lockfile.split("[[package]]").skip(1) {
        let field = |key: &str| {
            block.lines().find_map(|l| {
                l.trim()
                    .strip_prefix(key)
                    .and_then(|rest| rest.trim_start().strip_prefix('='))
                    .map(|v| v.trim().trim_matches('"').to_string())
            })
        };
        let name = field("name").expect("Cargo.lock package without a name");
        let version = field("version").expect("Cargo.lock package without a version");
        packages.push((name, version, field("source")));
    }
    packages
}

#[test]
fn every_midnight_package_in_cargo_lock_comes_from_crates_io() {
    let lock = read_repo_file("Cargo.lock");
    let packages = lock_packages(&lock);
    let midnight: Vec<_> = packages
        .iter()
        .filter(|(name, _, _)| name.starts_with("midnight-"))
        .collect();
    assert!(
        midnight.iter().any(|(n, _, _)| n == "midnight-ledger-v9"),
        "parser found no midnight-ledger-v9 in Cargo.lock"
    );

    for (name, version, source) in midnight {
        match source.as_deref() {
            Some(CRATES_IO_SOURCE) => {}
            None => assert!(
                WORKSPACE_MEMBERS.contains(&name.as_str()),
                "{name} {version} has no source in Cargo.lock but is not a workspace member \
                 (a path dependency?)"
            ),
            Some(other) => panic!(
                "{name} {version} resolves from `{other}`, not crates.io; the node builds \
                 the crates.io release"
            ),
        }
    }
}

#[test]
fn cargo_toml_declares_midnight_dependencies_from_the_registry_only() {
    let manifest = read_repo_file("Cargo.toml");

    for (section, line) in toml_lines(&manifest) {
        assert!(
            !(section.starts_with("[patch") || section.starts_with("[replace")),
            "Cargo.toml must not patch or replace crates (found `{section}`)"
        );
        // Inline entries (`midnight-x = { ... }`) and sub-tables
        // (`[dependencies.midnight-x]`) alike.
        let in_deps = section.contains("dependencies");
        let is_midnight = line.starts_with("midnight-") || section.contains(".midnight-");
        if in_deps && is_midnight {
            for key in ["git", "path", "registry", "branch", "tag", "rev"] {
                let has_key = line
                    .split([',', '{'])
                    .any(|part| part.trim().split('=').next().map(str::trim) == Some(key));
                assert!(
                    !has_key,
                    "midnight dependency in {section} uses `{key}`, so it is not the crates.io \
                     release the node builds: {line}"
                );
            }
        }
    }
}

#[test]
fn readme_ledger_8_table_matches_cargo_toml() {
    let manifest = read_repo_file("Cargo.toml");
    let readme = read_repo_file("README.md");

    let v8_pins: Vec<(String, String)> = toml_lines(&manifest)
        .into_iter()
        .filter(|(section, _)| section == "[dependencies]")
        .filter_map(|(_, line)| {
            let (key, value) = line.split_once('=')?;
            let key = key.trim();
            if !(key.starts_with("midnight-") && key.ends_with("-v8")) {
                return None;
            }
            let version = value
                .split(',')
                .find_map(|part| part.trim().strip_prefix("version"))?
                .trim_start()
                .strip_prefix('=')?
                .trim()
                .trim_matches('"')
                .to_string();
            Some((key.to_string(), version))
        })
        .collect();
    assert_eq!(
        v8_pins.len(),
        8,
        "expected eight `-v8` Ledger 8 pins in Cargo.toml, found {v8_pins:?}"
    );

    for (key, version) in v8_pins {
        let row = readme
            .lines()
            .map(str::trim)
            .find(|l| l.starts_with(&format!("| `{key}` |")))
            .unwrap_or_else(|| panic!("README.md Ledger 8 table has no row for `{key}`"));
        let last_cell = row
            .trim_end_matches('|')
            .rsplit('|')
            .next()
            .unwrap_or("")
            .trim();
        assert_eq!(
            last_cell,
            format!("`{version}`"),
            "README.md row for `{key}` disagrees with Cargo.toml"
        );
    }
}

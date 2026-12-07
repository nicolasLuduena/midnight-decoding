//! Structural cross-version symmetry checks.
//!
//! This module lives inside `src/` (rather than `tests/`) so that it can match
//! the `#[non_exhaustive]` [`LedgerVersion`] enum without a wildcard arm.
//! Adding a new ledger version variant is therefore a compile error here until
//! [`SUPPORTED_VERSIONS`] is updated, which immediately enforces that every
//! per-version module under `src/` and `tests/` has a sibling file for the new
//! version and is wired into its parent module.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use crate::LedgerVersion;

/// Every [`LedgerVersion`] supported by this crate.
///
/// Keep this slice in sync with the exhaustive match in [`version_number`].
const SUPPORTED_VERSIONS: &[LedgerVersion] = &[LedgerVersion::V8, LedgerVersion::V9];

/// Compile-time exhaustiveness guard over [`LedgerVersion`].
///
/// Matching without a wildcard inside the defining crate ensures that adding a
/// new [`LedgerVersion`] variant fails to compile here until it is also added
/// to [`SUPPORTED_VERSIONS`].
const fn version_number(version: LedgerVersion) -> u32 {
    match version {
        LedgerVersion::V8 => 8,
        LedgerVersion::V9 => 9,
    }
}

const _: () = {
    let mut i = 0;
    while i < SUPPORTED_VERSIONS.len() {
        let v = SUPPORTED_VERSIONS[i];
        assert!(version_number(v) == v.as_u32());
        let mut j = i + 1;
        while j < SUPPORTED_VERSIONS.len() {
            assert!(version_number(v) != version_number(SUPPORTED_VERSIONS[j]));
            j += 1;
        }
        i += 1;
    }
};

#[derive(Debug, Default)]
struct SymmetryReport {
    checked_dirs: Vec<PathBuf>,
    issues: Vec<String>,
}

fn supported_version_numbers() -> Vec<u32> {
    SUPPORTED_VERSIONS
        .iter()
        .copied()
        .map(version_number)
        .collect()
}

fn check_version_symmetry(
    root: &Path,
    roots: &[&str],
    supported_versions: &[u32],
) -> SymmetryReport {
    let expected: BTreeSet<u32> = supported_versions.iter().copied().collect();
    let mut dirs = Vec::new();
    for rel_root in roots {
        let dir = root.join(rel_root);
        if dir.is_dir() {
            collect_dirs(&dir, &mut dirs);
        }
    }
    dirs.sort();

    let mut report = SymmetryReport::default();

    for dir in dirs {
        let mut entries: Vec<PathBuf> = fs::read_dir(&dir)
            .unwrap_or_else(|err| panic!("failed to read directory {}: {err}", dir.display()))
            .map(|entry| {
                entry
                    .unwrap_or_else(|err| {
                        panic!("failed to read entry in {}: {err}", dir.display())
                    })
                    .path()
            })
            .collect();
        entries.sort();

        let present_versions: BTreeSet<u32> = entries
            .iter()
            .filter(|path| path.is_file())
            .filter_map(|path| parse_version_file_name(path))
            .filter(|version| expected.contains(version))
            .collect();

        if present_versions.is_empty() {
            continue;
        }

        let rel_dir = dir.strip_prefix(root).unwrap_or(&dir).to_path_buf();
        report.checked_dirs.push(rel_dir.clone());

        let present_list: Vec<String> = present_versions
            .iter()
            .map(|v| format!("v{v}.rs"))
            .collect();

        for version in &expected {
            if !present_versions.contains(version) {
                let missing = rel_dir.join(format!("v{version}.rs"));
                report.issues.push(format!(
                    "missing sibling version file: {} (present: {})",
                    missing.display(),
                    present_list.join(", ")
                ));
            }
        }

        if dir == root.join("tests") {
            continue;
        }

        let Some(parent_mod) = resolve_parent_module(root, &dir) else {
            let expected_rs = sibling_rs_path(&dir);
            let expected_mod = dir.join("mod.rs");
            report.issues.push(format!(
                "missing parent module file for {}: expected {} or {}",
                rel_dir.display(),
                expected_rs
                    .as_deref()
                    .and_then(|p| p.strip_prefix(root).ok())
                    .unwrap_or(&rel_dir)
                    .display(),
                expected_mod
                    .strip_prefix(root)
                    .unwrap_or(&expected_mod)
                    .display(),
            ));
            continue;
        };

        let parent_source = fs::read_to_string(&parent_mod)
            .unwrap_or_else(|err| panic!("failed to read {}: {err}", parent_mod.display()));
        let rel_parent = parent_mod.strip_prefix(root).unwrap_or(&parent_mod);

        for version in &present_versions {
            let mod_name = format!("v{version}");
            if !declares_external_mod(&parent_source, &mod_name) {
                let rel_file = rel_dir.join(format!("{mod_name}.rs"));
                report.issues.push(format!(
                    "unwired version module: {} exists but {} does not declare `mod {mod_name};`",
                    rel_file.display(),
                    rel_parent.display(),
                ));
            }
        }
    }

    report
}

fn collect_dirs(dir: &Path, out: &mut Vec<PathBuf>) {
    out.push(dir.to_path_buf());
    let mut subdirs: Vec<PathBuf> = fs::read_dir(dir)
        .unwrap_or_else(|err| panic!("failed to read directory {}: {err}", dir.display()))
        .map(|entry| {
            entry
                .unwrap_or_else(|err| panic!("failed to read entry in {}: {err}", dir.display()))
                .path()
        })
        .filter(|path| path.is_dir())
        .collect();
    subdirs.sort();
    for subdir in subdirs {
        collect_dirs(&subdir, out);
    }
}

fn parse_version_file_name(path: &Path) -> Option<u32> {
    let file_name = path.file_name()?.to_str()?;
    let digits = file_name.strip_prefix('v')?.strip_suffix(".rs")?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

fn sibling_rs_path(dir: &Path) -> Option<PathBuf> {
    let parent = dir.parent()?;
    let mut file_name = dir.file_name()?.to_os_string();
    file_name.push(".rs");
    Some(parent.join(file_name))
}

fn resolve_parent_module(root: &Path, dir: &Path) -> Option<PathBuf> {
    if dir == root.join("src") {
        let lib_rs = dir.join("lib.rs");
        return lib_rs.is_file().then_some(lib_rs);
    }

    if let Some(sibling_rs) = sibling_rs_path(dir)
        && sibling_rs.is_file()
    {
        return Some(sibling_rs);
    }

    let mod_rs = dir.join("mod.rs");
    mod_rs.is_file().then_some(mod_rs)
}

fn declares_external_mod(source: &str, mod_name: &str) -> bool {
    let stripped = strip_rust_comments(source);
    for line in stripped.lines() {
        let mut rest = line.trim();
        while let Some(after_attr) = rest.strip_prefix("#[") {
            let Some((_, after_close)) = after_attr.split_once(']') else {
                break;
            };
            rest = after_close.trim_start();
        }
        if let Some(after_pub) = rest.strip_prefix("pub") {
            let after_pub_trimmed = after_pub.trim_start();
            if let Some(after_paren) = after_pub_trimmed.strip_prefix('(') {
                let Some((_, after_close)) = after_paren.split_once(')') else {
                    continue;
                };
                rest = after_close.trim_start();
            } else if after_pub.starts_with(char::is_whitespace) {
                rest = after_pub_trimmed;
            }
        }
        let Some(after_mod) = rest.strip_prefix("mod") else {
            continue;
        };
        if !after_mod.starts_with(char::is_whitespace) {
            continue;
        }
        let after_mod = after_mod.trim_start();
        let Some(after_name) = after_mod.strip_prefix(mod_name) else {
            continue;
        };
        if after_name.trim_start().starts_with(';') {
            return true;
        }
    }
    false
}

fn strip_rust_comments(source: &str) -> String {
    let mut out = String::with_capacity(source.len());
    let mut chars = source.chars().peekable();
    let mut block_depth: usize = 0;

    while let Some(ch) = chars.next() {
        if block_depth > 0 {
            if ch == '/' && chars.peek() == Some(&'*') {
                chars.next();
                block_depth += 1;
            } else if ch == '*' && chars.peek() == Some(&'/') {
                chars.next();
                block_depth -= 1;
            } else if ch == '\n' {
                out.push('\n');
            }
            continue;
        }

        if ch == '\'' {
            out.push(ch);
            if chars.peek() == Some(&'\\') {
                if let Some(esc) = chars.next() {
                    out.push(esc);
                }
                if let Some(escaped) = chars.next() {
                    out.push(escaped);
                }
            } else if chars.peek() == Some(&'"') {
                if let Some(quote) = chars.next() {
                    out.push(quote);
                }
                if chars.peek() == Some(&'\'')
                    && let Some(close) = chars.next()
                {
                    out.push(close);
                }
            }
            continue;
        }

        if ch == '"' {
            out.push(ch);
            while let Some(str_ch) = chars.next() {
                out.push(str_ch);
                if str_ch == '\\' {
                    if let Some(escaped) = chars.next() {
                        out.push(escaped);
                    }
                } else if str_ch == '"' {
                    break;
                }
            }
            continue;
        }

        if ch == '/' && chars.peek() == Some(&'/') {
            chars.next();
            for next in chars.by_ref() {
                if next == '\n' {
                    out.push('\n');
                    break;
                }
            }
        } else if ch == '/' && chars.peek() == Some(&'*') {
            chars.next();
            block_depth = 1;
        } else {
            out.push(ch);
        }
    }

    out
}

#[test]
fn all_supported_ledger_versions_have_symmetric_wired_modules() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let versions = supported_version_numbers();
    let report = check_version_symmetry(manifest_dir, &["src", "tests"], &versions);

    assert!(
        report.checked_dirs.iter().any(|dir| dir.starts_with("src")),
        "expected versioned modules under src/"
    );
    assert!(
        report
            .checked_dirs
            .iter()
            .any(|dir| dir.starts_with("tests")),
        "expected versioned modules under tests/"
    );
    assert!(
        report.issues.is_empty(),
        "cross-version module symmetry violations found:\n- {}",
        report.issues.join("\n- ")
    );
}

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        use std::sync::atomic::{AtomicU64, Ordering};

        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "midnight-decoding-symmetry-{}-{}-{id}",
            label,
            std::process::id()
        ));
        if path.exists() {
            fs::remove_dir_all(&path).expect("clean stale temp dir");
        }
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn write(&self, rel: &str, contents: &str) {
        let full = self.path.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).expect("create parent dirs");
        }
        fs::write(&full, contents).expect("write temp file");
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[test]
fn symmetry_checker_reports_missing_sibling_version_files() {
    let temp = TempDir::new("missing-sibling");
    temp.write("src/lib.rs", "mod v8;\nmod v9;\n");
    temp.write("src/v8.rs", "");
    temp.write("src/v9.rs", "");
    temp.write("src/feature.rs", "pub mod v8;\n");
    temp.write("src/feature/v8.rs", "");
    temp.write("tests/suite.rs", "mod v9;\n");
    temp.write("tests/suite/v9.rs", "");

    let report = check_version_symmetry(&temp.path, &["src", "tests"], &[8, 9]);

    assert_eq!(report.issues.len(), 2, "issues: {:?}", report.issues);
    assert!(
        report
            .issues
            .iter()
            .any(|msg| msg.contains("src/feature/v9.rs") && msg.contains("missing sibling")),
        "expected missing src/feature/v9.rs in {:?}",
        report.issues
    );
    assert!(
        report
            .issues
            .iter()
            .any(|msg| msg.contains("tests/suite/v8.rs") && msg.contains("missing sibling")),
        "expected missing tests/suite/v8.rs in {:?}",
        report.issues
    );
}

#[test]
fn symmetry_checker_reports_unwired_orphan_version_files_and_accepts_mod_rs() {
    let temp = TempDir::new("unwired-orphan");
    temp.write(
        "src/orphan.rs",
        "pub(crate) mod v8;\n// mod v9;\n/* pub mod v9; */\n",
    );
    temp.write("src/orphan/v8.rs", "");
    temp.write("src/orphan/v9.rs", "");

    temp.write("src/nested/mod.rs", "pub(crate) mod v8;\npub mod v9;\n");
    temp.write("src/nested/v8.rs", "");
    temp.write("src/nested/v9.rs", "");

    let report = check_version_symmetry(&temp.path, &["src"], &[8, 9]);

    assert_eq!(report.issues.len(), 1, "issues: {:?}", report.issues);
    assert!(
        report.issues[0].contains("src/orphan/v9.rs")
            && report.issues[0].contains("src/orphan.rs")
            && report.issues[0].contains("mod v9;"),
        "unexpected issue: {:?}",
        report.issues
    );
}

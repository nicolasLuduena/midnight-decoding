//! Verifies the structural verification-gate contracts from issue #12:
//!
//! 1. `fuzz/Cargo.toml` enables the `block` feature, declares `[[bin]]` targets
//!    covering all required `block` and `typed::v{8,9}` entry points, and stays
//!    in sync with `FUZZ_TARGETS` and fixture corpus seeding in
//!    `scripts/verify-heavy.sh`.
//! 2. `.github/workflows/ci.yml` runs a supply-chain dependency advisory check
//!    against `Cargo.lock`, catches unintended `api/public-api.txt` drift, and
//!    preserves all 7 feature-matrix combinations.
//!
//! Runs under all feature sets, including `--no-default-features`.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// Strips a `# ...` comment outside single- or double-quoted strings.
fn strip_hash_comment(line: &str) -> &str {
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

/// Strips `// ...` line comments from Rust source (sufficient for contract
/// symbol presence checks without matching doc/comment mentions).
fn strip_rust_line_comments(src: &str) -> String {
    let mut out = String::with_capacity(src.len());
    for line in src.lines() {
        let mut in_double = false;
        let mut escaped = false;
        let bytes = line.as_bytes();
        let mut cut = line.len();
        let mut i = 0;
        while i < bytes.len() {
            let b = bytes[i];
            if in_double {
                if escaped {
                    escaped = false;
                } else if b == b'\\' {
                    escaped = true;
                } else if b == b'"' {
                    in_double = false;
                }
            } else if b == b'"' {
                in_double = true;
            } else if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                cut = i;
                break;
            }
            i += 1;
        }
        out.push_str(&line[..cut]);
        out.push('\n');
    }
    out
}

fn unquote(raw: &str) -> Option<&str> {
    let trimmed = raw.trim();
    if let Some(inner) = trimmed.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        return Some(inner);
    }
    if let Some(inner) = trimmed
        .strip_prefix('\'')
        .and_then(|s| s.strip_suffix('\''))
    {
        return Some(inner);
    }
    None
}

#[derive(Debug)]
struct FuzzBin {
    name: String,
    path: String,
}

fn parse_fuzz_bins(manifest: &str) -> Vec<FuzzBin> {
    let mut bins = Vec::new();
    let mut in_bin = false;
    let mut name: Option<String> = None;
    let mut path: Option<String> = None;

    let flush = |bins: &mut Vec<FuzzBin>, name: &mut Option<String>, path: &mut Option<String>| {
        if let (Some(n), Some(p)) = (name.take(), path.take()) {
            bins.push(FuzzBin { name: n, path: p });
        }
    };

    for raw_line in manifest.lines() {
        let line = strip_hash_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line == "[[bin]]" {
            if in_bin {
                flush(&mut bins, &mut name, &mut path);
            }
            in_bin = true;
            continue;
        }
        if line.starts_with('[') {
            if in_bin {
                flush(&mut bins, &mut name, &mut path);
                in_bin = false;
            }
            continue;
        }
        if !in_bin {
            continue;
        }
        if let Some((key, val)) = line.split_once('=') {
            let key = key.trim();
            if key == "name" {
                name = unquote(val).map(ToOwned::to_owned);
            } else if key == "path" {
                path = unquote(val).map(ToOwned::to_owned);
            }
        }
    }

    if in_bin {
        flush(&mut bins, &mut name, &mut path);
    }

    bins
}

fn fuzz_manifest_enables_block_feature(manifest: &str) -> bool {
    let mut section = String::new();
    let mut in_inline_midnight_decoding = false;
    let mut inline_buf = String::new();
    let mut table_buf = String::new();

    for raw_line in manifest.lines() {
        let line = strip_hash_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_inline_midnight_decoding = false;
            section = line.to_owned();
            continue;
        }

        if section == "[dependencies.midnight-decoding]" {
            table_buf.push_str(line);
            table_buf.push('\n');
        } else if section == "[dependencies]" {
            if in_inline_midnight_decoding {
                inline_buf.push_str(line);
                if line.contains('}') {
                    in_inline_midnight_decoding = false;
                }
            } else if let Some((key, val)) = line.split_once('=')
                && key.trim() == "midnight-decoding"
            {
                inline_buf.push_str(val);
                if val.contains('{') && !val.contains('}') {
                    in_inline_midnight_decoding = true;
                }
            }
        }
    }

    let combined = format!("{inline_buf}\n{table_buf}");
    combined.contains("\"block\"") || combined.contains("'block'")
}

fn parse_verify_heavy_fuzz_targets(script: &str) -> Vec<String> {
    let mut targets = Vec::new();
    let mut in_array = false;

    for raw_line in script.lines() {
        let line = strip_hash_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if !in_array {
            if let Some(rest) = line.strip_prefix("FUZZ_TARGETS=(") {
                let body = if let Some(before_close) = rest.strip_suffix(')') {
                    before_close
                } else {
                    in_array = true;
                    rest
                };
                for token in body.split_whitespace() {
                    let clean = unquote(token).unwrap_or(token);
                    if !clean.is_empty() {
                        targets.push(clean.to_owned());
                    }
                }
            }
            continue;
        }

        let (body, ended) = match line.find(')') {
            Some(pos) => (&line[..pos], true),
            None => (line, false),
        };
        for token in body.split_whitespace() {
            let clean = unquote(token).unwrap_or(token);
            if !clean.is_empty() {
                targets.push(clean.to_owned());
            }
        }
        if ended {
            break;
        }
    }

    targets
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_rs_files(&path, out);
        } else if path.extension().and_then(|ext| ext.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

#[test]
fn fuzz_manifest_and_verify_heavy_targets_stay_in_sync() {
    let root = repo_root();
    let fuzz_dir = root.join("fuzz");
    let manifest_path = fuzz_dir.join("Cargo.toml");
    let manifest = fs::read_to_string(&manifest_path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", manifest_path.display()));

    assert!(
        fuzz_manifest_enables_block_feature(&manifest),
        "fuzz/Cargo.toml must enable the `block` feature on `midnight-decoding`"
    );

    let bins = parse_fuzz_bins(&manifest);
    assert!(
        !bins.is_empty(),
        "fuzz/Cargo.toml must declare [[bin]] fuzz targets"
    );

    let mut manifest_names = BTreeSet::new();
    for bin in &bins {
        let target_path = fuzz_dir.join(&bin.path);
        assert!(
            target_path.is_file(),
            "fuzz/Cargo.toml declares [[bin]] `{}` at missing file {}",
            bin.name,
            target_path.display()
        );
        assert!(
            manifest_names.insert(bin.name.clone()),
            "duplicate [[bin]] target name `{}` in fuzz/Cargo.toml",
            bin.name
        );
    }

    let script_path = root.join("scripts/verify-heavy.sh");
    let script = fs::read_to_string(&script_path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", script_path.display()));
    let script_targets: BTreeSet<String> = parse_verify_heavy_fuzz_targets(&script)
        .into_iter()
        .collect();

    assert_eq!(
        manifest_names, script_targets,
        "[[bin]] targets in fuzz/Cargo.toml must match FUZZ_TARGETS in scripts/verify-heavy.sh"
    );
}

#[test]
fn fuzz_targets_cover_required_block_and_typed_entry_points() {
    let root = repo_root();
    let fuzz_dir = root.join("fuzz");
    let manifest = fs::read_to_string(fuzz_dir.join("Cargo.toml")).unwrap();
    let bins = parse_fuzz_bins(&manifest);

    let mut source_paths: BTreeSet<PathBuf> =
        bins.iter().map(|bin| fuzz_dir.join(&bin.path)).collect();
    for helper_dir in [fuzz_dir.join("common"), fuzz_dir.join("src")] {
        let mut helpers = Vec::new();
        collect_rs_files(&helper_dir, &mut helpers);
        source_paths.extend(helpers);
    }

    let mut per_file: Vec<(PathBuf, String)> = Vec::new();
    let mut combined = String::new();
    for path in source_paths {
        let raw = fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
        let code = strip_rust_line_comments(&raw);
        combined.push_str(&code);
        combined.push('\n');
        per_file.push((path, code));
    }

    for required_symbol in [
        "Block::decode_with_max_size",
        "Metadata::decode_with_max_size",
        "read_block_with_limits",
        "events_with_max_size",
        "decode_transaction_with_limits",
        "decode_system_transaction_with_limits",
    ] {
        assert!(
            combined.contains(required_symbol),
            "fuzz targets must exercise `{required_symbol}`"
        );
    }

    let covers_outcome_settle = per_file.iter().any(|(_, code)| {
        code.contains("outcome::settle") || (code.contains("outcome") && code.contains("settle("))
    });
    assert!(
        covers_outcome_settle,
        "fuzz targets must exercise `outcome::settle`"
    );

    let covers_v8_tx = per_file
        .iter()
        .any(|(_, code)| code.contains("v8") && code.contains("decode_transaction_with_limits"));
    let covers_v9_tx = per_file
        .iter()
        .any(|(_, code)| code.contains("v9") && code.contains("decode_transaction_with_limits"));
    assert!(
        covers_v8_tx && covers_v9_tx,
        "fuzz targets must exercise both `typed::v8::decode_transaction_with_limits` and `typed::v9::decode_transaction_with_limits`"
    );

    let covers_v8_sys = per_file.iter().any(|(_, code)| {
        code.contains("v8") && code.contains("decode_system_transaction_with_limits")
    });
    let covers_v9_sys = per_file.iter().any(|(_, code)| {
        code.contains("v9") && code.contains("decode_system_transaction_with_limits")
    });
    assert!(
        covers_v8_sys && covers_v9_sys,
        "fuzz targets must exercise both `typed::v8::decode_system_transaction_with_limits` and `typed::v9::decode_system_transaction_with_limits`"
    );

    let script = fs::read_to_string(root.join("scripts/verify-heavy.sh")).unwrap();
    assert!(
        script.contains("tests") && script.contains("fixtures") && script.contains(".hex"),
        "scripts/verify-heavy.sh must seed fuzz corpora from tests/fixtures/*.hex"
    );
    assert!(
        script.contains("preprod_blocks.json"),
        "scripts/verify-heavy.sh must seed block/events fuzz corpora from tests/fixtures/preprod_blocks.json"
    );
}

#[test]
fn ci_workflow_enforces_advisory_check_public_api_drift_and_full_matrix() {
    let root = repo_root();
    let ci_path = root.join(".github/workflows/ci.yml");
    let raw_ci = fs::read_to_string(&ci_path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", ci_path.display()));
    let ci: String = raw_ci
        .lines()
        .map(strip_hash_comment)
        .collect::<Vec<_>>()
        .join("\n");

    let has_advisory_check = [
        "cargo-audit",
        "cargo audit",
        "rustsec/audit-check",
        "cargo-deny",
        "cargo deny",
        "cargo-deny-action",
    ]
    .iter()
    .any(|needle| ci.contains(needle));
    assert!(
        has_advisory_check,
        ".github/workflows/ci.yml must include a dependency advisory check (cargo-audit / rustsec/audit-check / cargo-deny)"
    );

    let has_public_api_check = [
        "api/public-api.txt",
        "verify-heavy.sh api",
        "cargo public-api",
        "cargo-public-api",
    ]
    .iter()
    .any(|needle| ci.contains(needle));
    assert!(
        has_public_api_check,
        ".github/workflows/ci.yml must check for unintended `api/public-api.txt` drift"
    );

    let api_snapshot = root.join("api/public-api.txt");
    let snapshot_text = fs::read_to_string(&api_snapshot)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", api_snapshot.display()));
    assert!(
        !snapshot_text.trim().is_empty(),
        "api/public-api.txt must exist and be non-empty"
    );

    for matrix_entry in [
        "--no-default-features",
        "--no-default-features --features block",
        "--no-default-features --features ledger-8",
        "--no-default-features --features ledger-9",
        "name: default",
        "--all-features",
        "-p midnight-node",
    ] {
        assert!(
            ci.contains(matrix_entry),
            ".github/workflows/ci.yml must preserve existing CI matrix target `{matrix_entry}`"
        );
    }
}

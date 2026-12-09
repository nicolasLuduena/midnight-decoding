#!/usr/bin/env bash
set -euo pipefail

# Ensure ~/.cargo/bin is available even in non-login shells.
if [[ -d "${HOME:-}/.cargo/bin" ]] && [[ ":${PATH}:" != *":${HOME}/.cargo/bin:"* ]]; then
    export PATH="${HOME}/.cargo/bin:${PATH}"
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

API_SNAPSHOT="${REPO_ROOT}/api/public-api.txt"
FUZZ_TARGETS=(
    "inspect"
    "read_transaction"
    "read_system_transaction"
    "viewing_key"
)

usage() {
    cat <<'EOF'
Usage: scripts/verify-heavy.sh [COMMAND] [OPTIONS]

Layer-B heavy verification suite for local/desktop execution.

Commands:
  all             Run powerset, api, mutants, and fuzz (default)
  powerset        Run clippy and tests across the full Cargo feature powerset
  api             Compare live `cargo public-api --simplified --all-features` against api/public-api.txt
  mutants         Run `cargo mutants --in-diff` against ${MUTANTS_BASE:-origin/main}...HEAD
  fuzz            Seed fuzz corpora from tests/fixtures/*.hex and run all fuzz targets
  --update-api    Regenerate api/public-api.txt from live `cargo public-api --simplified --all-features`
  -h, --help      Show this help message

Options:
  --all-mutants   Run full-crate mutation testing instead of `--in-diff` (for `mutants` or `all`)

Environment variables:
  MUTANTS_BASE    Base git ref for incremental mutation testing (default: origin/main)
  FUZZ_SECONDS    Max total seconds per fuzz target (default: 30)
EOF
}

require_cmd() {
    local cmd="$1"
    if ! command -v "${cmd}" >/dev/null 2>&1; then
        echo "error: required command '${cmd}' not found on PATH (${PATH})" >&2
        exit 1
    fi
}

run_powerset() {
    require_cmd cargo
    echo "==> [powerset] cargo hack --feature-powerset clippy"
    cargo hack --feature-powerset clippy --locked --all-targets -- -D warnings
    echo "==> [powerset] cargo hack --feature-powerset test"
    cargo hack --feature-powerset test --locked
}

update_api() {
    require_cmd cargo
    mkdir -p "$(dirname "${API_SNAPSHOT}")"
    local tmp_api
    tmp_api="$(mktemp)"
    trap 'rm -f "${tmp_api:-}"' RETURN
    echo "==> [api] regenerating ${API_SNAPSHOT}"
    cargo public-api --simplified --all-features > "${tmp_api}"
    mv "${tmp_api}" "${API_SNAPSHOT}"
    echo "==> [api] updated ${API_SNAPSHOT} ($(wc -l < "${API_SNAPSHOT}") lines)"
}

run_api() {
    require_cmd cargo
    if [[ ! -f "${API_SNAPSHOT}" ]]; then
        echo "error: ${API_SNAPSHOT} does not exist; run './scripts/verify-heavy.sh --update-api'" >&2
        exit 1
    fi
    local tmp_api
    tmp_api="$(mktemp)"
    trap 'rm -f "${tmp_api:-}"' RETURN
    echo "==> [api] checking public API against ${API_SNAPSHOT}"
    cargo public-api --simplified --all-features > "${tmp_api}"
    if ! diff -u "${API_SNAPSHOT}" "${tmp_api}"; then
        echo >&2
        echo "error: public API drift detected against ${API_SNAPSHOT}" >&2
        echo "If intentional, run './scripts/verify-heavy.sh --update-api' and commit the snapshot." >&2
        exit 1
    fi
    echo "==> [api] public API matches ${API_SNAPSHOT}"
}

run_mutants() {
    local all_mutants="${1:-false}"
    require_cmd cargo
    require_cmd git

    if [[ "${all_mutants}" == "true" ]]; then
        echo "==> [mutants] running full-crate mutation testing"
        cargo mutants
        return
    fi

    local base="${MUTANTS_BASE:-origin/main}"
    if ! git rev-parse --verify --quiet "${base}^{commit}" >/dev/null; then
        echo "error: MUTANTS_BASE ref '${base}' not found; fetch it or set MUTANTS_BASE" >&2
        exit 1
    fi

    local tmp_diff
    tmp_diff="$(mktemp)"
    trap 'rm -f "${tmp_diff:-}"' RETURN

    git diff "${base}...HEAD" > "${tmp_diff}"
    if [[ ! -s "${tmp_diff}" ]]; then
        echo "==> [mutants] diff against ${base}...HEAD is empty; skipping incremental mutants (pass --all-mutants for a full run)"
        return
    fi

    echo "==> [mutants] running cargo mutants --in-diff against ${base}...HEAD"
    cargo mutants --in-diff "${tmp_diff}"
}

seed_fuzz_corpora() {
    require_cmd python3
    python3 - "${REPO_ROOT}" "${FUZZ_TARGETS[@]}" <<'PY'
import pathlib
import sys

repo_root = pathlib.Path(sys.argv[1])
targets = sys.argv[2:]
fixtures_dir = repo_root / "tests" / "fixtures"
corpus_root = repo_root / "fuzz" / "corpus"

# Deterministic valid Jubjub scalar (1 in little-endian) + 32-byte coin public key
# so viewing_key seeds immediately decode real transactions and exercise matching.
sample_vk_prefix = bytes([1] + [0] * 31) + bytes(32)

hex_files = sorted(fixtures_dir.glob("*.hex"))
for target in targets:
    (corpus_root / target).mkdir(parents=True, exist_ok=True)

seeded = 0
for hex_path in hex_files:
    raw_text = hex_path.read_text(encoding="utf-8").strip()
    if raw_text.startswith(("0x", "0X")):
        raw_text = raw_text[2:]
    compact = "".join(raw_text.split())
    payload = bytes.fromhex(compact)
    seed_name = f"seed_{hex_path.stem}"

    for target in targets:
        dest = corpus_root / target / seed_name
        dest.write_bytes(payload)
        if target == "viewing_key":
            vk_dest = corpus_root / target / f"{seed_name}_vk"
            vk_dest.write_bytes(sample_vk_prefix + payload)
    seeded += 1

print(f"==> [fuzz] seeded {seeded} fixture(s) into {len(targets)} fuzz corpora")
PY
}

run_fuzz() {
    require_cmd cargo
    local seconds="${FUZZ_SECONDS:-30}"
    seed_fuzz_corpora

    for target in "${FUZZ_TARGETS[@]}"; do
        echo "==> [fuzz] running target '${target}' for ${seconds}s"
        cargo +nightly fuzz run "${target}" -- "-max_total_time=${seconds}"
    done
}

main() {
    local command="all"
    local all_mutants="false"

    while [[ $# -gt 0 ]]; do
        case "$1" in
            all|powerset|api|mutants|fuzz)
                command="$1"
                shift
                ;;
            --update-api)
                command="update-api"
                shift
                ;;
            --all-mutants)
                all_mutants="true"
                shift
                ;;
            -h|--help)
                usage
                exit 0
                ;;
            *)
                echo "error: unknown argument '$1'" >&2
                usage >&2
                exit 1
                ;;
        esac
    done

    case "${command}" in
        all)
            run_powerset
            run_api
            run_mutants "${all_mutants}"
            run_fuzz
            ;;
        powerset)
            run_powerset
            ;;
        api)
            run_api
            ;;
        update-api)
            update_api
            ;;
        mutants)
            run_mutants "${all_mutants}"
            ;;
        fuzz)
            run_fuzz
            ;;
    esac
}

main "$@"

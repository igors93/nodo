#!/usr/bin/env bash
# Runs every libFuzzer target within fixed limits and fails on any finding.
#
# usage: scripts/run_fuzzers.sh <build-dir> [seconds-per-target] [jobs]
#
# The build directory must be configured with NODO_BUILD_FUZZERS=ON and
# sanitizers (docs/getting-started/testing.md). The corpus in
# <build-dir>/fuzz-corpus is kept between runs; inputs that fail are written to
# <build-dir>/fuzz-artifacts.
set -euo pipefail

if [[ $# -lt 1 || $# -gt 3 ]]; then
    sed -n '2,10p' "$0" >&2
    exit 2
fi

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD_DIR="$(cd "$1" && pwd)"
export FUZZ_SECONDS="${2:-60}"
JOBS="${3:-2}"

# Limits for one input. A slower or larger run is reported as a finding.
export INPUT_SECONDS=10
export MEMORY_MB=2048
export ALLOCATION_MB=256
[[ "$FUZZ_SECONDS" =~ ^[1-9][0-9]*$ && "$JOBS" =~ ^[1-9][0-9]*$ ]] || exit 2

SUFFIX=""
if [[ -f "$BUILD_DIR/nodo_fuzz_seeds.exe" ]]; then
    SUFFIX=".exe"
fi
# Windows executables do not understand the paths of a POSIX shell.
native_path() {
    if command -v cygpath >/dev/null 2>&1; then cygpath -m "$1"; else echo "$1"; fi
}
ROOT_DIR="$(native_path "$ROOT_DIR")"
export ROOT_DIR BUILD_DIR SUFFIX
DATA_DIR="$(native_path "$BUILD_DIR")"
export DATA_DIR

TARGETS=()
while IFS=$'\t' read -r name source limit; do
    limit="${limit%$'\r'}"
    if [[ ! "$name" =~ ^[a-z0-9_]+$ || ! "$limit" =~ ^[1-9][0-9]*$ ||
          ! -f "$ROOT_DIR/fuzz/$source.cpp" || ! -x "$BUILD_DIR/nodo_fuzz_$name$SUFFIX" ]]; then
        echo "No fuzz executable for $source; is NODO_BUILD_FUZZERS on?" >&2
        exit 2
    fi
    TARGETS+=("$name" "$limit")
done < "$BUILD_DIR/fuzz-targets.tsv"
sources=("$ROOT_DIR"/fuzz/*Fuzzer.cpp)
(( ${#TARGETS[@]} == 2 * ${#sources[@]} )) || exit 2

rm -rf "$BUILD_DIR/fuzz-artifacts"
mkdir -p "$BUILD_DIR/fuzz-artifacts" "$BUILD_DIR/fuzz-logs" "$BUILD_DIR/fuzz-replay"
"$BUILD_DIR/nodo_fuzz_seeds$SUFFIX" "$ROOT_DIR" "$DATA_DIR/fuzz-seeds"

run_target() {
    local name="$1" limit="$2" log="$BUILD_DIR/fuzz-logs/$1.log" status=0
    # Replay every byte before libFuzzer can minimize, deduplicate or truncate it.
    timeout --kill-after=10 120 "$BUILD_DIR/nodo_fuzz_replay$SUFFIX" "$name" \
        --report "$DATA_DIR/fuzz-replay/$name.json" "$DATA_DIR/fuzz-seeds/$name" \
        "$ROOT_DIR/fuzz/regressions/$name" >"$BUILD_DIR/fuzz-logs/$name.replay" 2>&1 || {
        tail -n 30 "$BUILD_DIR/fuzz-logs/$name.replay"
        return 1
    }
    mkdir -p "$BUILD_DIR/fuzz-corpus/$name"
    # The outer timeout only stops a fuzzer that ignores its own limits.
    timeout --kill-after=10 "$((FUZZ_SECONDS + 300))" \
        "$BUILD_DIR/nodo_fuzz_$name$SUFFIX" \
        "$DATA_DIR/fuzz-corpus/$name" "$DATA_DIR/fuzz-seeds/$name" \
        "$ROOT_DIR/fuzz/regressions/$name" \
        -max_total_time="$FUZZ_SECONDS" -timeout="$INPUT_SECONDS" \
        -rss_limit_mb="$MEMORY_MB" -malloc_limit_mb="$ALLOCATION_MB" \
        -max_len="$limit" -use_value_profile=1 -print_final_stats=1 \
        -artifact_prefix="$DATA_DIR/fuzz-artifacts/$name-" \
        >"$log" 2>&1 || status=$?
    local runs coverage
    runs="$(sed -n 's/^stat::number_of_executed_units: *//p' "$log")"
    coverage="$(sed -n 's/.* cov: \([0-9]*\).*/\1/p' "$log" | tail -n 1)"
    # A fuzzer that ran nothing proves nothing.
    if [[ "$status" -eq 0 && "${runs:-0}" -gt 0 && "${coverage:-0}" -gt 0 ]]; then
        echo "PASS $name: $runs runs, coverage ${coverage:-0}"
        return 0
    fi
    echo "FAIL $name: exit $status, ${runs:-0} runs"
    tail -n 60 "$log"
    return 1
}
export -f run_target

echo "Fuzzing ${#sources[@]} targets for $FUZZ_SECONDS s each, $JOBS at a time."
if ! printf '%s\n' "${TARGETS[@]}" |
    xargs -P "$JOBS" -n 2 bash -c 'run_target "$1" "$2"' _ ; then
    echo "Fuzzing found problems; inputs are in $BUILD_DIR/fuzz-artifacts." >&2
    exit 1
fi
echo "No findings."

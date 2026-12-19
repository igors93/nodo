#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD_DIR="${NODO_CMAKE_DIR:-$ROOT_DIR/build/cmake}"

if [ ! -f "$BUILD_DIR/CTestTestfile.cmake" ]; then
    echo "Configure and build Nodo before running the four-validator devnet." >&2
    exit 2
fi

# CTest can exit successfully when the only matching test is skipped.
report="$(mktemp "${TMPDIR:-/tmp}/nodo-four-validator.XXXXXXXX")"
trap 'rm -f -- "$report"' EXIT
ctest --test-dir "$BUILD_DIR" -R '^node_FourValidatorDevnetTests$' \
    --no-tests=error --output-on-failure --parallel 1 --output-junit "$report"

"${PYTHON:-python3}" - "$ROOT_DIR/scripts" "$report" <<'PY'
import sys
sys.path.insert(0, sys.argv[1])
from ci_native import check_results

try:
    check_results(sys.argv[2], {"node_FourValidatorDevnetTests"})
except ValueError as error:
    sys.exit(str(error))
PY

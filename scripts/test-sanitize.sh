#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
prefix="${MBEDTLS_PREFIX:-$HOME/.local/mbedtls-3.6.4}"

case "${1:-asan}" in
  asan|--asan)
    mode=asan
    build_dir=build/asan
    sanitize_flags="-fsanitize=address,undefined -fno-omit-frame-pointer"
    ;;
  tsan|--tsan)
    mode=tsan
    build_dir=build/tsan
    sanitize_flags="-fsanitize=thread -fno-omit-frame-pointer"
    ;;
  *)
    echo "usage: $0 [--asan|--tsan]" >&2
    exit 2
    ;;
esac

# Always reconfigure: idempotent, and refreshes sanitizer flags, -Werror and
# changed MBEDTLS_PREFIX paths in an existing cache.
cmake -S . -B "$build_dir" -G Ninja \
  -DCMAKE_BUILD_TYPE=Debug \
  -DCMAKE_C_COMPILER=gcc \
  -DXA_WARNINGS_AS_ERRORS=ON \
  -DCMAKE_PREFIX_PATH="$prefix" \
  -DCMAKE_C_FLAGS="$sanitize_flags" \
  -DCMAKE_EXE_LINKER_FLAGS="$sanitize_flags"
cmake --build "$build_dir"
if [ "$mode" = tsan ]; then
  export TSAN_OPTIONS="suppressions=$PWD/scripts/tsan-suppressions.txt${TSAN_OPTIONS:+:$TSAN_OPTIONS}"
fi
if [ "$mode" = tsan ] && command -v setarch >/dev/null 2>&1; then
  setarch "$(uname -m)" -R ctest --test-dir "$build_dir" --output-on-failure
else
  ctest --test-dir "$build_dir" --output-on-failure
fi

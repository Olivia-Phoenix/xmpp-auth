#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
prefix="${MBEDTLS_PREFIX:-$HOME/.local/mbedtls-3.6.4}"
cmake -S . -B build/wsl -G Ninja \
  -DCMAKE_BUILD_TYPE=Debug \
  -DCMAKE_C_COMPILER=gcc \
  -DXA_WARNINGS_AS_ERRORS=ON \
  -DCMAKE_PREFIX_PATH="$prefix"
cmake --build build/wsl
if [ "${1:-}" != "" ]; then
  ctest --test-dir build/wsl --output-on-failure -R "$1"
else
  ctest --test-dir build/wsl --output-on-failure
fi

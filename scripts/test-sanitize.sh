#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
# Configure when missing or when the cache is not a sanitizer -Werror build.
if [ ! -f build/asan/build.ninja ] \
   || ! grep -q -- '-fsanitize=address' build/asan/CMakeCache.txt 2>/dev/null \
   || ! grep -q 'XA_WARNINGS_AS_ERRORS:BOOL=ON' build/asan/CMakeCache.txt 2>/dev/null; then
  cmake -S . -B build/asan -G Ninja \
    -DCMAKE_BUILD_TYPE=Debug \
    -DCMAKE_C_COMPILER=gcc \
    -DXA_WARNINGS_AS_ERRORS=ON \
    -DCMAKE_C_FLAGS="-fsanitize=address,undefined -fno-omit-frame-pointer" \
    -DCMAKE_EXE_LINKER_FLAGS="-fsanitize=address,undefined"
fi
cmake --build build/asan
ctest --test-dir build/asan --output-on-failure

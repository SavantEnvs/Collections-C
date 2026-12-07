#!/usr/bin/env bash
# mayhem/build.sh — build the Collections-C fuzz harnesses and the upstream munit test suite.
#
# Upstream builds libcollectc with CMake; the library is plain C with no dependencies and no
# generated files, so we compile its sources directly (same file set as src/CMakeLists.txt):
#   1) a sanitized static library ($SANITIZER_FLAGS $DEBUG_FLAGS) linked into every harness,
#      plus SanCov (-fsanitize=fuzzer-no-link) for the libFuzzer binaries,
#   2) each harness twice: libFuzzer binary /mayhem/fuzz_<x> and /mayhem/fuzz_<x>-standalone,
#   3) the upstream unit tests (test/unit/*_test.c + munit.c) with NORMAL flags, for test.sh.
# All objects go under build/ (gitignored upstream); re-running rebuilds in place, offline.
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
: "${AR:=ar}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

SRC="${SRC:-/mayhem}"
cd "$SRC"

LIB_SOURCES=(src/*.c src/sized/*.c src/memory/*.c)
INCS=(-Isrc/include -Isrc/include/sized -Isrc/include/memory -Imayhem/harnesses)
TARGETS=(pqueue hashtable tsttable treetable array deque list slist array_sized ring_buffer pool)
TESTS=(array deque list hashset hashtable pqueue queue slist stack treeset treetable ring_buffer
       tst_table array_sized dynamic_pool static_pool)

# build_lib <dir> <flags...>: compile the library sources into <dir>/libcollectc.a
build_lib() {
    local dir="$1" f; shift
    rm -rf "$dir"; mkdir -p "$dir"
    for f in "${LIB_SOURCES[@]}"; do
        "$CC" "$@" -c "$f" -o "$dir/$(echo "${f%.c}" | tr / _).o"
    done
    "$AR" rcs "$dir/libcollectc.a" "$dir"/*.o
}

# 1) Sanitized library, twice: with SanCov edge instrumentation (-fsanitize=fuzzer-no-link) for the
#    libFuzzer binaries, and without it for the standalone reproducers (which link no libFuzzer
#    runtime, so they must also build when SANITIZER_FLAGS is empty).
FUZZ_FLAGS=($SANITIZER_FLAGS $DEBUG_FLAGS)
build_lib build/fuzz "${FUZZ_FLAGS[@]}" -fsanitize=fuzzer-no-link "${INCS[@]}"
build_lib build/standalone "${FUZZ_FLAGS[@]}" "${INCS[@]}"
"$CC" "${FUZZ_FLAGS[@]}" -c mayhem/lsan_off.c -o build/fuzz/lsan_off.o

# 2) Harnesses: fuzzer + standalone reproducer.
"$CC" "${FUZZ_FLAGS[@]}" -c "$STANDALONE_FUZZ_MAIN" -o build/fuzz/standalone_main.o
for t in "${TARGETS[@]}"; do
    h="mayhem/harnesses/fuzz_${t}.c"
    "$CC" "${FUZZ_FLAGS[@]}" $LIB_FUZZING_ENGINE "${INCS[@]}" "$h" build/fuzz/lsan_off.o \
        build/fuzz/libcollectc.a -lm -o "$SRC/fuzz_${t}"
    "$CC" "${FUZZ_FLAGS[@]}" "${INCS[@]}" "$h" build/fuzz/standalone_main.o build/fuzz/lsan_off.o \
        build/standalone/libcollectc.a -lm -o "$SRC/fuzz_${t}-standalone"
done

# 3) Upstream unit tests with normal flags (as upstream's CMake: -Wall, no sanitizers).
build_lib build/tests -O1 -Wall $COVERAGE_FLAGS "${INCS[@]}"
for t in "${TESTS[@]}"; do
    "$CC" -O1 $COVERAGE_FLAGS "${INCS[@]}" test/unit/munit.c "test/unit/${t}_test.c" \
        build/tests/libcollectc.a -lm -o "build/tests/${t}_test"
done
echo "build.sh: built ${#TARGETS[@]} harnesses and ${#TESTS[@]} test runners"

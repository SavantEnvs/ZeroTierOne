#!/usr/bin/env bash
# mayhem/build.sh — build the ZeroTier core (node/*.cpp + osdep/OSUtils.cpp, the objects upstream's
# `make core` archives into libzerotiercore.a) with the sanitizers, link the libFuzzer harnesses in
# mayhem/harnesses/ against it, and build upstream's selftest (zerotier-selftest) with normal flags
# for mayhem/test.sh. Objects go under mayhem/build/ (gitignored by mayhem/.gitignore).
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
: "${SRC:=/mayhem}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS
cd "$SRC"

# Upstream's core object list (objects.mk CORE_OBJS), as sources. The x64 asm salsa/ed25519
# objects are left out on purpose: without ZT_USE_X64_ASM_SALSA2012 / ZT_USE_FAST_X64_ED25519 the
# portable C++ implementations are used, so the crypto is instrumented too.
CORE_SRCS=$(sed -n '/^CORE_OBJS=/,/^$/p' objects.mk | grep -o '[A-Za-z0-9_/]*\.o' | sed 's/\.o$/.cpp/')
INCS="-I. -Iinclude -Inode -isystem ext -Iext/prometheus-cpp-lite-1.0/core/include -Iext/prometheus-cpp-lite-1.0/simpleapi/include -Iext/opentelemetry-cpp-api-only/include"
DEFS="-DZT_BUILD_PLATFORM=1 -DZT_BUILD_ARCHITECTURE=2"

# compile_all <outdir> <flags...> : compile every core source into <outdir>, in parallel
compile_all() {
  local out="$1"; shift
  mkdir -p "$out"
  printf '%s\n' $CORE_SRCS | xargs -P "$MAYHEM_JOBS" -I{} sh -c \
    'o="$0/$(echo {} | tr / _ | sed "s/\.cpp$/.o/")"; x=; [ {} = node/ECC.cpp ] && x="$ECC_EXTRA";
     '"$CXX"' -std=c++17 -pthread '"$INCS $DEFS"' "$@" $x -c {} -o "$o"' "$out" "$@"
}
# node/ECC.cpp (the C25519/Ed25519 field arithmetic, curve25519-donna/ref10 style) left-shifts
# negative limbs by design on every key agreement and signature; only that one UBSan check
# (shift-base) is relaxed, on that one file. ASan and the rest of UBSan stay on and halting.
ECC_EXTRA=""
case "$SANITIZER_FLAGS" in *undefined*) ECC_EXTRA="-fno-sanitize=shift-base" ;; esac
export ECC_EXTRA

# 1) Sanitized core + harnesses. ZT_NO_TYPE_PUNNING is upstream's own switch for strict-alignment
# targets (make-linux.mk sets it for ARM/MIPS/...): on x86 the core reads integers through casted,
# unaligned pointers by design (Buffer::at, Utils), which UBSan's alignment check reports on every
# packet. With the switch the same code paths use byte-wise loads, so UBSan stays fully enabled.
FUZZ_FLAGS="$SANITIZER_FLAGS $DEBUG_FLAGS -O1 -fsanitize=fuzzer-no-link -DZT_NO_TYPE_PUNNING"
compile_all mayhem/build/fuzz $FUZZ_FLAGS
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c mayhem/lsan_off.cc -o mayhem/build/lsan_off.o
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o mayhem/build/standalone_main.o
for h in mayhem/harnesses/zt_*.cpp; do
  n=$(basename "$h" .cpp)
  $CXX -std=c++17 -pthread $INCS $DEFS $FUZZ_FLAGS -c "$h" -o "mayhem/build/$n.o"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE -pthread "mayhem/build/$n.o" mayhem/build/fuzz/*.o \
    mayhem/build/lsan_off.o -o "$SRC/$n"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS -pthread "mayhem/build/$n.o" mayhem/build/fuzz/*.o mayhem/build/standalone_main.o \
    mayhem/build/lsan_off.o -o "$SRC/$n-standalone"
done

# 2) Upstream's selftest with normal (release) flags, for mayhem/test.sh
compile_all mayhem/build/test -O2 -DNDEBUG $COVERAGE_FLAGS
$CXX -std=c++17 -pthread $INCS $DEFS -O2 -DNDEBUG $COVERAGE_FLAGS -c selftest.cpp -o mayhem/build/selftest.o
$CXX -pthread $COVERAGE_FLAGS mayhem/build/selftest.o mayhem/build/test/*.o -o mayhem/build/zerotier-selftest

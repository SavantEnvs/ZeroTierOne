#!/usr/bin/env bash
#
# mayhem/test.sh — RUN this repo's OWN functional test suite (already built by mayhem/build.sh).
# exit 0 = pass. EDIT per repo. PATCH-grade oracle: after an agent patches the source, the grader
# rebuilds (build.sh) then runs this. DELETE this file if the repo has no meaningful tests.
#
# IMPORTANT:
#  * Must assert BEHAVIOR/OUTPUT, not just exit status. The oracle has to check asserted values /
#    golden-output diffs / known-answer results — so a PATCH that "fixes" a bug by making the program
#    exit(0) (or any no-op) FAILS here. Running inputs and checking only "exit 0 / didn't crash" is
#    NOT a functional test (it's trivially reward-hackable) — use the project's real assertion suite.
#  * Do NOT build here — mayhem/build.sh already compiled the test suite (with the project's normal
#    flags). This script only RUNS the pre-built tests and reports counts. If the test runner is
#    missing, that's a build.sh bug — fail loudly rather than silently rebuilding.
#  * REQUIRED OUTPUT — a CTRF (https://ctrf.io) summary so Mayhem/the PATCH grader reads the counts:
#      - writes a CTRF JSON report to ${CTRF_REPORT:-$SRC/ctrf-report.json}, and
#      - prints a one-line `CTRF {...}` marker to stdout (same JSON, compact).
#    Only `results.summary` (with tests/passed/failed/pending/skipped/other) is required.
#    Use the emit_ctrf helper below; it computes tests = passed+failed+skipped and sets the exit
#    code (0 iff failed==0). Map your framework's output to passed/failed/skipped.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${MAYHEM_JOBS:=$(nproc)}"   # build parallelism; env-overridable, falls back to nproc (use -j"$MAYHEM_JOBS")
cd "$SRC"

# emit_ctrf <tool> <passed> <failed> [skipped] [pending] [other]
# Writes a CTRF report (file + stdout `CTRF {...}` marker) and returns non-zero iff failed>0.
emit_ctrf() {
  local tool="$1" passed="$2" failed="$3" skipped="${4:-0}" pending="${5:-0}" other="${6:-0}"
  local tests=$(( passed + failed + skipped + pending + other ))
  cat > "${CTRF_REPORT:-$SRC/ctrf-report.json}" <<JSON
{
  "results": {
    "tool": { "name": "$tool" },
    "summary": {
      "tests": $tests,
      "passed": $passed,
      "failed": $failed,
      "pending": $pending,
      "skipped": $skipped,
      "other": $other
    }
  }
}
JSON
  printf 'CTRF {"results":{"tool":{"name":"%s"},"summary":{"tests":%d,"passed":%d,"failed":%d,"pending":%d,"skipped":%d,"other":%d}}}\n' \
    "$tool" "$tests" "$passed" "$failed" "$pending" "$skipped" "$other"
  [ "$failed" -eq 0 ]
}

# Upstream's own selftest (selftest.cpp, built by build.sh with release flags). It checks known-answer
# vectors (hex, Salsa20, SHA-512, Poly1305, C25519/Ed25519), the packet codec, identity
# validation/serialization, certificate agreement and the Phy socket layer, printing one verdict per
# check. Each expected verdict line below is one test case: present = passed, absent = failed.
BIN="$SRC/mayhem/build/zerotier-selftest"
[ -x "$BIN" ] || { echo "missing $BIN (build.sh should have built it)" >&2; emit_ctrf zerotier-selftest 0 1 0; exit 1; }
OUT=$(mktemp); trap 'rm -f "$OUT"' EXIT
( cd "$(mktemp -d)" && "$BIN" ) >"$OUT" 2>&1
rc=$?
cat "$OUT"
passed=0; failed=0
check() {
  if grep -Eq -- "$1" "$OUT"; then passed=$((passed+1)); else echo "FAILED: expected /$1/" >&2; failed=$((failed+1)); fi
}
check '^\[other\] Testing hex/unhex\.\.\. PASS'
check '^\[other\] Testing InetAddress encode/decode\.\.\. 127\.0\.0\.1/9993 feed:dead:babe:dead:beef:f00d:1234:5678/12345'
check '^\[other\] Testing/fuzzing Dictionary\.\.\. PASS'
check '^\[crypto\] Testing Salsa20\.\.\. PASS'
check '^\[crypto\] Testing SHA-512\.\.\. PASS'
check '^\[crypto\] Testing Poly1305\.\.\. PASS'
check '^\[crypto\] Testing C25519 and Ed25519 against test vectors\.\.\. PASS'
check '^\[crypto\] Testing C25519 ECC key agreement\.\.\. PASS'
check '^\[crypto\] Testing Ed25519 ECC signatures\.\.\. PASS'
check '^\[packet\] Testing Packet encoder/decoder\.\.\. \(compressed: [0-9]+, decompressed: 1116\) PASS'
check '^\[identity\] Validate known-good identity\.\.\. PASS'
check '^\[identity\] Validate known-bad identity\.\.\. PASS \(i\.e\. it failed\)'
check '^\[identity\] Locally validate identity: PASS'
check '^\[identity\] Serialize and deserialize \(w/private\): PASS'
check '^\[identity\] Serialize and deserialize \(no private\): PASS'
check '^\[identity\] Serialize and deserialize \(ASCII w/private\): PASS'
check '^\[identity\] Serialize and deserialize \(ASCII no private\): PASS'
check '^\[certificate\] A agrees with B and B with A\.\.\. yes, yes\.'
check '^\[certificate\] A agrees with B and B with A\.\.\. no, no\.'
check '^\[phy\] Testing UDP send/receive\.\.\. got 10000 packets, OK'
check '^\[phy\] Testing TCP\.\.\. got 10 connect successes, 2 failures, and 10000000 bytes, OK'
# the run as a whole: exit status 0 and no failure banner
if [ "$rc" -eq 0 ] && ! grep -q 'SOMETHING FAILED\|FAILED!' "$OUT"; then passed=$((passed+1)); else echo "FAILED: selftest exit $rc / failure banner" >&2; failed=$((failed+1)); fi
emit_ctrf zerotier-selftest "$passed" "$failed" 0

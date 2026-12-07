#!/usr/bin/env bash
# mayhem/test.sh — RUN the upstream munit unit tests built by mayhem/build.sh (build/tests/*_test).
# Each munit runner asserts container contents/return values and prints
# "<P> of <T> (..%) tests successful, <S> (..%) test skipped."; that line is parsed per runner.
# A runner that prints no summary (crashed, or exited without running) counts as a failure.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
SRC="${SRC:-/mayhem}"
cd "$SRC"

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

TESTS=(array deque list hashset hashtable pqueue queue slist stack treeset treetable ring_buffer
       tst_table array_sized dynamic_pool static_pool)
passed=0; failed=0; skipped=0
for t in "${TESTS[@]}"; do
  bin="build/tests/${t}_test"
  if [ ! -x "$bin" ]; then
    echo "test.sh: missing $bin (run mayhem/build.sh first)" >&2
    failed=$((failed + 1)); continue
  fi
  out=$("$bin" 2>&1); rc=$?
  line=$(printf '%s\n' "$out" | grep -E '^[0-9]+ of [0-9]+ \(.*\) tests successful, [0-9]+ ' | tail -1)
  if [ -z "$line" ]; then
    echo "test.sh: $t printed no munit summary (exit $rc)" >&2
    printf '%s\n' "$out" | tail -20 >&2
    failed=$((failed + 1)); continue
  fi
  read -r ok total sk < <(printf '%s\n' "$line" | sed -E 's/^([0-9]+) of ([0-9]+) .* ([0-9]+) \(.*skipped.*/\1 \2 \3/')
  bad=$(( total - ok - sk ))
  [ "$bad" -lt 0 ] && bad=0
  [ "$rc" -ne 0 ] && [ "$bad" -eq 0 ] && bad=1
  echo "$t: $line (exit $rc)"
  passed=$((passed + ok)); failed=$((failed + bad)); skipped=$((skipped + sk))
done
emit_ctrf munit "$passed" "$failed" "$skipped"

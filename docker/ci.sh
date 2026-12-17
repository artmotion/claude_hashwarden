#!/usr/bin/env bash
# Runs the CI checks inside the build container (or on any Linux box with
# the same tools). Usage: ci.sh [all|fmt|clippy|test|coverage|deny|release|windows]...
# A summary goes to ci-report/summary.txt, full logs to ci-report/<stage>.log.
set -u
cd /src 2>/dev/null || cd "$(dirname "$0")/.."
report=ci-report
mkdir -p "$report"
summary="$report/summary.txt"
stages=("$@")
[ ${#stages[@]} -eq 0 ] && stages=(all)
if [ "${stages[0]}" = all ]; then
  stages=(fmt clippy test coverage deny release)
fi
{
  echo "Hashwarden local CI - $(date -Iseconds)"
  echo "commit: $(git rev-parse --short HEAD 2>/dev/null || echo '?') $(git status --porcelain 2>/dev/null | grep -q . && echo '(uncommitted changes)')"
  echo "rustc: $(rustc -V)"
  echo
} > "$summary"

failed=0
run() { # stage command...
  local stage=$1; shift
  local log="$report/$stage.log" start=$SECONDS
  echo "==> $stage"
  if "$@" > "$log" 2>&1; then
    printf '%-9s ok      %5ss\n' "$stage" $((SECONDS - start)) | tee -a "$summary"
  else
    failed=1
    printf '%-9s FAILED  %5ss  (see %s)\n' "$stage" $((SECONDS - start)) "$log" | tee -a "$summary"
    # The interesting part of the log, so the summary alone is enough to act on.
    grep -E -A12 "panicked at|^---- |^error|^warning: |FAILED" "$log" | head -80 | sed 's/^/    /' >> "$summary"
  fi
}

for s in "${stages[@]}"; do
  case $s in
    fmt)      run fmt cargo fmt --all -- --check ;;
    clippy)   run clippy cargo clippy --workspace --all-targets --color never -- -D warnings ;;
    test)     run test cargo test --workspace --all-targets --no-fail-fast ;;
    coverage)
      run coverage cargo llvm-cov --workspace --all-targets --no-fail-fast --fail-under-lines 90 --summary-only
      grep -E '^TOTAL' "$report/coverage.log" | tr -s ' ' | sed 's/^/    /' >> "$summary" ;;
    deny)     run deny cargo deny check ;;
    release)
      run release cargo build --release -p hashwarden
      mkdir -p dist && cp "$CARGO_TARGET_DIR/release/hashwarden" dist/hashwarden-linux-x86_64 2>/dev/null \
        && echo "    -> dist/hashwarden-linux-x86_64" >> "$summary" ;;
    windows)  # experimental: Windows binary via MinGW (CI uses MSVC)
      run windows-clippy cargo clippy --workspace --all-targets --target x86_64-pc-windows-gnu --color never -- -D warnings
      run windows cargo build --release -p hashwarden --target x86_64-pc-windows-gnu
      mkdir -p dist && cp "$CARGO_TARGET_DIR/x86_64-pc-windows-gnu/release/hashwarden.exe" dist/hashwarden-windows-gnu.exe 2>/dev/null \
        && echo "    -> dist/hashwarden-windows-gnu.exe" >> "$summary" ;;
    *) echo "unknown stage: $s" >&2; exit 2 ;;
  esac
done

echo
cat "$summary"
exit $failed

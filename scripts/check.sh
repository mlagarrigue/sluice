#!/bin/sh
# Everything CI checks on a pull request, runnable before pushing:
#
#   scripts/check.sh
#
# Stops at the first failure of the root module's steps and prints that
# step's output only; a passing step prints its name. The nested modules and
# the hygiene check are independent of each other, so they all run whatever
# one of them gives, each failure printed, and the script fails at the end:
# a red that belongs to the machine (a load generator's test under a loaded
# host) must not hide whether the audit or the hygiene check passes. The tools are the pinned versions CI uses; the
# devcontainer installs them, `go install` does elsewhere (see
# CONTRIBUTING.md).
set -eu
cd "$(dirname "$0")/.."

log=$(mktemp)
trap 'rm -f "$log"' EXIT

# step <name> <command...>: run quietly, show the output on failure and
# stop there.
step() {
  check "$@"
  [ "$failed" -eq 0 ] || exit 1
}

# check <name> <command...>: as step, but the steps after it still run.
failed=0
check() {
  name=$1
  shift
  printf '## %s' "$name"
  if "$@" >"$log" 2>&1; then
    echo
  else
    echo " FAILED"
    cat "$log" >&2
    failed=1
  fi
}

# The root's files and the top-level directories git tracks, not ".": a
# directory the repository excludes may hold Go files of its own, which this
# check does not judge. They are given as directories, so that gofumpt leaves
# out what it leaves out of a walk (testdata, generated files).
format() {
  # shellcheck disable=SC2046 # one argument per directory, none has a space
  unformatted=$(gofumpt -l ./*.go $(git ls-files '*.go' | sed -n 's#/.*##p' | sort -u))
  if [ -n "$unformatted" ]; then
    echo "not gofumpt-formatted:"
    echo "$unformatted"
    return 1
  fi
}

# nested <dir>: vet and lint a module beside the root one, which the root's
# ./... skips, and run the tests that need nothing of their own. Only
# benchmarks/ stays in CI, its tests being a campaign; the others need
# nothing — the comparison server's skip without SLUICE_PG, the generator's
# calibrate against the clock, and interop/ links quic-go rather than
# reaching for a peer, so its nineteen tests run here in under a second with
# nothing skipped. A check that does not run them is a gate that goes green
# while CI is red: that is how main stayed red for four commits on
# 2026-10-24, and how a change of the root module broke interop/ undetected
# the same evening (the request body streaming by default, b2b76e2).
nested() {
  (cd "$1" && GOWORK=off go vet ./... && GOWORK=off golangci-lint run ./...) || return 1
  case $1 in
    interop) (cd "$1" && GOWORK=off go test ./...) ;;
    # SLUICE_PG emptied on purpose: the runner has none, so its integration
    # tests skip there and what this reproduces is the runner's own result.
    # On a machine that has the variable they want the study's tables loaded
    # (go run ./internal/bench/cmd/pgfixtures), which is a campaign's
    # preparation and not a gate's.
    comparison/sluice) (cd "$1" && SLUICE_PG= GOWORK=off go test -race ./...) ;;
    # The same for the first contender: its check against R wants the
    # tables too, and builds R and the generator; what stays is the refusal
    # of what it does not serve.
    comparison/go-nethttp) (cd "$1" && SLUICE_PG= GOWORK=off go test ./...) ;;
    # The two tests skipped are the calibration the study demands of its own
    # machines; the list is the one in .github/workflows/ci.yml, and
    # TestCheckRunsTheNestedTestsCIRuns holds the two equal. Each name is
    # anchored on its own rather than grouped in parentheses: a parser that
    # splits a command on parentheses then reads the end anchor as the start
    # of a command whose name comes from a variable, which is a shape a shell
    # wrapper may well refuse to run.
    comparison/loadgen) (cd "$1" && GOWORK=off go test -skip '^TestCalibration$|^TestTrivialServesEveryScenario$' ./...) ;;
    # The audit tool reads build records and hosts: its tests build their own
    # binaries in a temporary directory and want nothing else.
    audit) (cd "$1" && GOWORK=off go test ./...) ;;
  esac
}

step vet go vet ./...
# The per-OS files and their tests type-check from any host.
step "vet windows" env GOOS=windows go vet ./...
step "vet macOS" env GOOS=darwin go vet ./...
step format format
step lint golangci-lint run ./...
step test go test -race -shuffle=on ./...
for m in interop benchmarks comparison/sluice comparison/loadgen comparison/go-nethttp audit; do
  check "nested $m" nested "$m"
done
check hygiene scripts/check-hygiene.sh
[ "$failed" -eq 0 ] || exit 1
echo "ok"

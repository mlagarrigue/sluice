#!/bin/sh
# Runs the public QUIC Interop Runner locally, sluice against one peer, on
# each side of the handshake, and prints the result of every case:
#
#   scripts/interop-runner.sh [peer]      # default peer: quic-go
#   scripts/interop-runner.sh --matrix [peer|all]
#   scripts/interop-runner.sh --unpullable
#
# SIDE=server or SIDE=client runs one direction only, sluice in that role;
# the default runs both. --matrix prints, as JSON, the {peer, side} pairs a
# full pass crosses: every implementation in the runner's list at
# RUNNER_REF, on each side its role allows (a server-only peer meets
# sluice as a client, a client-only one meets it as a server). It reads the
# list over HTTPS and needs only curl and jq. --unpullable tries to pull the
# image of every peer UNPULLABLE names, and fails naming those the registry
# serves again: they belong back in the matrix. It needs curl, jq and docker.
#
# Needs docker (with compose), python3, tshark 4.5 or newer, jq and git.
# The runner is cloned into RUNNER_DIR (default: a directory under the
# system temporary directory) at RUNNER_REF (default: the commit pinned
# below, so that a result read today reads the same tomorrow); TESTS
# narrows the cases (comma separated, the runner's names). The image is
# built from the working tree, or pulled when IMAGE names a published one
# (ghcr.io/mlagarrigue/sluice-interop:latest, the last release),
# and the sluice entry is added to the runner's implementation list; the
# runner's own directories are left as it leaves them, so a second run
# reuses the clone and its virtual environment.
#
# The exit status says whether every case the pass ran came out as
# interop/expected-results.json records it (scripts/interop-expect.sh): a
# red case is a failure only where the file expects it green, a 127 is an
# unsupported case the runner records as such, and a case that turns green
# where the file says otherwise fails too, until the file records it. A peer
# the file has no entry for fails as well: the matrix is read at the pinned
# RUNNER_REF, so a new peer arrives with a deliberate bump of that commit,
# and its results are read and written down in the same change.
# INTEROP_UNJUDGED=<reason> reports such a peer without judging it, for a
# first look, and prints the reason. The logs of every case stay in
# RUNNER_DIR/logs for reading.
set -eu
cd "$(dirname "$0")/.."

RUNNER_DIR=${RUNNER_DIR:-${TMPDIR:-/tmp}/quic-interop-runner}
# Pinned by commit, as h2spec is in interop-http.sh: the revision the
# results in docs/reference/protocol-positions.md were read at. repo_test.go refuses a
# branch here, since a branch moves under the results.
RUNNER_REF=${RUNNER_REF:-ab039a4a4b43ae2e21bb5704c9fad1f8fe6257d6}
TESTS=${TESTS:-handshake,transfer,longrtt,chacha20,multiplexing,retry,resumption,zerortt,http3,blackhole,keyupdate,ecn,amplificationlimit,handshakeloss,transferloss,handshakecorruption,transfercorruption,ipv6,v2,rebind-port,rebind-addr,connectionmigration}
image=${IMAGE:-sluice-interop:local}
SIDE=${SIDE:-both}
# Peers of the runner's list whose image its registry no longer serves:
# every case against them fails before reaching sluice, so --matrix leaves
# them out and a run names them. mvfst: ghcr.io answers 403 for
# mvfst-interop:latest since October 2026 (run 40779702220), where an image
# beside it answers 200. Space separated; a peer leaves the list when its
# image is served again, with its record written back.
UNPULLABLE=${UNPULLABLE-mvfst}

fail() {
  echo "interop-runner: $*" >&2
  exit 1
}

# The runner's list at the pinned commit, read whole before anything is drawn
# from it: in a pipe, curl's failure is lost and jq exits 0 on an empty input.
read_list() {
  url="https://raw.githubusercontent.com/quic-interop/quic-interop-runner/$RUNNER_REF/implementations_quic.json"
  # An empty answer is tested apart: some releases of jq -e exit 0 on it.
  list=$(curl -fsSL "$url") && [ -n "$list" ] &&
    printf '%s' "$list" | jq -e 'type == "object" and length > 0' >/dev/null ||
    fail "the runner's list cannot be read at $url"
}

if [ "${1:-}" = "--matrix" ]; then
  want=${2:-all}
  read_list
  printf '%s' "$list" |
    jq -c --arg want "$want" --arg unpullable "$UNPULLABLE" '
      ($unpullable | split(" ") | map(select(. != ""))) as $gone
      | [ to_entries[]
        | select(.key != "sluice" and ($want == "all" or .key == $want))
        | select(.key as $k | $gone | index($k) | not)
        | .key as $peer | .value.role as $role
        | (if $role != "server" then {peer: $peer, side: "server"} else empty end),
          (if $role != "client" then {peer: $peer, side: "client"} else empty end) ]
      | if length == 0 then error("no implementation named \($want) in the runner list, or its image is not served (UNPULLABLE)") else . end'
  exit
fi

# The reader of UNPULLABLE's promise: without it a peer whose image is
# served again would stay out of the matrix with nothing to say so.
if [ "${1:-}" = "--unpullable" ]; then
  read_list
  served=''
  for peer in $UNPULLABLE; do
    peer_image=$(printf '%s' "$list" | jq -r --arg p "$peer" '.[$p].image // empty')
    [ -n "$peer_image" ] || fail "UNPULLABLE names $peer, which the runner list at $RUNNER_REF does not hold; take it out of the list"
    if docker pull -q "$peer_image" >/dev/null 2>&1; then
      echo "$peer: $peer_image is served again"
      served="$served $peer"
    else
      echo "$peer: $peer_image is still not served"
    fi
  done
  [ -z "$served" ] || fail "served again:$served; take each out of UNPULLABLE in scripts/interop-runner.sh, run a pass against it and write its record in interop/expected-results.json"
  exit
fi

peer=${1:-quic-go}
case $SIDE in
server | client | both) ;;
*) fail "SIDE is $SIDE; want server, client or both" ;;
esac
for tool in docker python3 tshark jq git; do
  command -v "$tool" >/dev/null 2>&1 || fail "$tool is not installed"
done

echo "## image"
if [ -n "${IMAGE:-}" ]; then
  docker pull -q "$image" >/dev/null
  echo "pulled $image"
else
  docker build -q -f interop/Dockerfile -t "$image" . >/dev/null
  echo "built $image"
fi

echo "## runner"
if [ ! -d "$RUNNER_DIR/.git" ]; then
  # Cloned without a checkout, then checked out at the ref: a commit as
  # well as a branch or tag, where --branch takes only the last two.
  git clone -q --no-checkout \
    https://github.com/quic-interop/quic-interop-runner "$RUNNER_DIR"
  git -C "$RUNNER_DIR" checkout -q "$RUNNER_REF"
fi
echo "$(git -C "$RUNNER_DIR" rev-parse --short HEAD) in $RUNNER_DIR"
if [ ! -x "$RUNNER_DIR/.venv/bin/python" ]; then
  python3 -m venv "$RUNNER_DIR/.venv"
  "$RUNNER_DIR/.venv/bin/pip" install -q -r "$RUNNER_DIR/requirements.txt"
fi
# The runner reads its implementations from one JSON file; sluice goes in
# beside the others, pointing at the image just built. Idempotent.
impls="$RUNNER_DIR/implementations_quic.json"
jq --arg image "$image" '. + {sluice: {image: $image, url: "https://github.com/mlagarrigue/sluice", role: "both"}}' \
  "$impls" >"$impls.tmp" && mv "$impls.tmp" "$impls"

# The peer's image, pulled before any case: one the registry no longer
# serves would fail every case before reaching sluice, and the runner's own
# output says so only in a compose error per case.
peer_image=$(jq -r --arg p "$peer" '.[$p].image // empty' "$impls")
[ -n "$peer_image" ] || fail "no implementation named $peer in the runner list at $RUNNER_REF"
case " $UNPULLABLE " in
*" $peer "*) fail "the image of $peer, $peer_image, is listed as not served (UNPULLABLE); its cases cannot run" ;;
esac
docker pull -q "$peer_image" >/dev/null || fail "the image of $peer, $peer_image, cannot be pulled: the registry does not serve it, and every case would fail before reaching sluice; list it in UNPULLABLE"

# run <server> <client>: one direction, with the runner's debug output,
# which is the only place each container's own output and the compliance
# check's verdict appear (the runner keeps no log of a case it skipped).
# The runner exits non-zero when a case fails, which is a result here, not
# an error.
run() {
  echo "## server $1, client $2"
  (
    cd "$RUNNER_DIR"
    # The runner refuses a log directory that exists: one per direction.
    rm -rf "logs/$1_$2" "logs/$1_$2-first" "logs/$1_$2-again"
    # A run that crashes writes no results, and the file of a run before it
    # would be read in its place: they go first.
    rm -f "results_$1_$2.json" "results_$1_$2-again.json"
    .venv/bin/python run.py -d -s "$1" -c "$2" -t "$TESTS" -l "logs/$1_$2" -j "results_$1_$2.json" || true
    # A direction that wrote no results at all is run once more: a tool the
    # runner drives can crash mid-direction and leave no file (tshark, from
    # a PPA that keeps no older build to pin, exited 255 on 2026-10-27). A
    # second direction without results is refused below, as a first one
    # was; the first try's logs stay under -first.
    if [ ! -f "results_$1_$2.json" ]; then
      echo "## server $1, client $2: no results, once more"
      if [ -d "logs/$1_$2" ]; then mv "logs/$1_$2" "logs/$1_$2-first"; fi
      .venv/bin/python run.py -d -s "$1" -c "$2" -t "$TESTS" -l "logs/$1_$2" -j "results_$1_$2.json" || true
    fi
    # A failed case is run once more and keeps both results: the runner's
    # own capture sometimes misses a handshake both ends completed
    # ("Expected exactly one version. Got []", a quarter-size pcap on one
    # side), and a weekly matrix red for that says nothing. A case red twice
    # stays red; the table shows both words, so a case that needed the
    # second try is seen, not hidden.
    [ -f "results_$1_$2.json" ] || return 0
    failed=$(jq -r '[.results[0][] | select(.result == "failed") | .name] | join(",")' "results_$1_$2.json")
    [ -n "$failed" ] || return 0
    echo "## server $1, client $2, once more: $failed"
    .venv/bin/python run.py -d -s "$1" -c "$2" -t "$failed" -l "logs/$1_$2-again" -j "results_$1_$2-again.json" || true
    [ -f "results_$1_$2-again.json" ] || return 0
    jq --slurpfile again "results_$1_$2-again.json" '
      ($again[0].results[0] | map({(.name): .result}) | add // {}) as $a
      | .results[0] |= map(if $a[.name] then {first: .result} + . + {result: $a[.name]} else . end)
    ' "results_$1_$2.json" >"results_$1_$2.tmp"
    mv "results_$1_$2.tmp" "results_$1_$2.json"
  )
}
# A direction not run stands as a pass with no cases, so the table and the
# expectation read two files either way and check nothing on that side.
asServer=$RUNNER_DIR/results_sluice_$peer.json
asClient=$RUNNER_DIR/results_${peer}_sluice.json
none=$RUNNER_DIR/results_none.json
echo '{"results": [[]]}' >"$none"
if [ "$SIDE" != client ]; then run sluice "$peer"; else asServer=$none; fi
if [ "$SIDE" != server ]; then run "$peer" sluice; else asClient=$none; fi
# The runner writes no results when it refuses its arguments — a case name
# it does not know, a peer missing from its list — and says why above.
for f in "$asServer" "$asClient"; do
  [ -f "$f" ] || fail "the runner wrote no $(basename "$f"); its output above says why"
done

# The table: one row per case, one column per direction, from the JSON the
# runner wrote (results[0] is the single server/client pair of each run).
echo "## results"
jq -r --arg peer "$peer" -n '
  ($peer) as $p
  | [input, input] as [$asServer, $asClient]
  | def word: if .first then "\(.first), then \(.result)" else .result end;
  ($asServer.results[0] | map({(.name): word}) | add // {}) as $s
  | ($asClient.results[0] | map({(.name): word}) | add // {}) as $c
  | "| case | sluice server, \($p) client | \($p) server, sluice client |",
    "|---|---|---|",
    ($s + $c | keys_unsorted[] | "| \(.) | \($s[.] // "-") | \($c[.] // "-") |")
' "$asServer" "$asClient"

echo "## expected"
if jq -e --arg peer "$peer" 'has($peer)' interop/expected-results.json >/dev/null; then
  # The coverage floor: what each side was asked for. A side not run has an
  # empty list and is not judged, which is what $none stands for above; a
  # side that was run and wrote nothing — the runner skips a whole pair when
  # its compliance check fails — is refused instead of passing silently.
  CASES_SERVER=''
  CASES_CLIENT=''
  if [ "$SIDE" != client ]; then CASES_SERVER=$TESTS; fi
  if [ "$SIDE" != server ]; then CASES_CLIENT=$TESTS; fi
  export CASES_SERVER CASES_CLIENT
  scripts/interop-expect.sh "$peer" "$asServer" "$asClient"
elif [ -n "${INTEROP_UNJUDGED:-}" ]; then
  echo "interop-runner: no expected results for $peer: reported, not judged ($INTEROP_UNJUDGED)"
else
  # interop-expect.sh refuses a peer the file does not list, and says so.
  scripts/interop-expect.sh "$peer" "$asServer" "$asClient"
fi

#!/usr/bin/env bash
#
# run-testnet-node.sh - follow the Aere Network public testnet (chain 28001) from block 0 with the node this
#                       repository builds, the same binary that follows chain 2800.
#
# Without --validator it holds no key and signs nothing. It checks the genesis, the registries and the options against SHA256SUMS,
# builds the node with ../run-node.sh --no-start, and starts a full sync that verifies
# every block, the post-quantum certificates included.
#
# Usage:
#   ./run-testnet-node.sh [options]
#
# Options:
#   --data-path <dir>    Node data directory. Default: ./testnet-data next to this script.
#   --besu <path>        An already built besu launcher (skips the build). Default: the build of ../run-node.sh.
#   --build-dir <dir>    Passed to ../run-node.sh. Default: ../.besu-build
#   --p2p-port <n>       P2P (TCP+UDP) port. Default: 30303.
#   --rpc-port <n>       JSON-RPC port, on 127.0.0.1 only. Default: 8545.
#   --full-threshold     Judge anchor certificates at the network's own seal threshold (use it once the node has
#                        reached the head: see README.md, "After the first sync").
#   --validator          Run as an ADMITTED validator: also load your two key files and emit post-quantum seals.
#                        Only after we confirm that your row is in a published registry epoch (README.md, section 3).
#   --keys-dir <dir>     Where validator-keys.sh wrote the two key files. Default: ~/.aere-validator/keys
#   --trim-trie-logs     With the node STOPPED: delete the trie logs older than the last 512 blocks, then stop. Needed once, on a
#                        data directory synced before this option existed (README.md, "Disk"). Takes under a minute.
#   --first-sync         For a node still on its FIRST sync from block 0: leave the trie log limit off until the node is at the
#                        head (README.md, "Disk"). A data directory without a database gets this by itself; pass it once to a
#                        node that began its first sync with an older revision. --trim-trie-logs ends it.
#   --dry-run            Verify the files and print the command, then stop.
#   -h | --help          Print this help and exit.
#
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DATA="$HERE/testnet-data"; BESU=""; BUILD="$HERE/../.besu-build"; P2P=30303; RPC=8545; CEILING=1; DRY=0; TRIM=0; VALIDATOR=0; KEYS=~/.aere-validator/keys
FIRST=0
die() { printf 'FATAL: %s\n' "$*" >&2; exit 1; }
need() { [ $# -ge 2 ] && [ -n "$2" ] || die "$1 needs a value"; }
while [ $# -gt 0 ]; do
  case "$1" in
    --data-path) need "$@"; DATA="$2"; shift 2 ;;
    --besu) need "$@"; BESU="$2"; shift 2 ;;
    --build-dir) need "$@"; BUILD="$2"; shift 2 ;;
    --p2p-port) need "$@"; P2P="$2"; shift 2 ;;
    --rpc-port) need "$@"; RPC="$2"; shift 2 ;;
    --full-threshold) CEILING=""; shift ;;
    --validator) VALIDATOR=1; shift ;;
    --keys-dir) need "$@"; KEYS="$2"; shift 2 ;;
    --trim-trie-logs) TRIM=1; shift ;;
    --first-sync) FIRST=1; shift ;;
    --dry-run) DRY=1; shift ;;
    -h|--help) awk 'NR>=2 && /^#/{sub(/^# ?/,"");print;next} NR>=2{exit}' "${BASH_SOURCE[0]}"; exit 0 ;;
    *) die "unknown option: $1 (try --help)" ;;
  esac
done
for v in "$P2P" "$RPC"; do case "$v" in ''|*[!0-9]*) die "a port must be a number: '$v'" ;; esac; done

# 1. the files are the published ones
( cd "$HERE" && sha256sum -c --quiet SHA256SUMS ) || die "a file does not match SHA256SUMS; refusing to run"
[ "$(grep -c . "$HERE/SHA256SUMS")" -ge 11 ] || die "SHA256SUMS lists too few files; refusing to run"
echo "files: $(grep -c . "$HERE/SHA256SUMS") verified against SHA256SUMS"

# 2. the node (../run-node.sh rebuilds only when the patch series of this repository changed since the last build)
if [ -z "$BESU" ]; then
  [ "$DRY" = 1 ] || bash "$HERE/../run-node.sh" --no-start --build-dir "$BUILD" $([ "$VALIDATOR" = 1 ] && echo --new-validator)
  BESU="$BUILD/build/install/besu/bin/besu"
fi
[ "$DRY" = 1 ] || [ -x "$BESU" ] || die "no built node found (${BESU:-none}); pass --besu <path to bin/besu>"

# 3. the options of the running network, with the paths of this directory
OPTS="$(sed -e "s#@GENESIS@#$HERE/genesis.json#g" -e "s#@REGISTRIES@#$HERE/registries#g" "$HERE/options.txt" | tr '\n' ' ')"
if [ "$VALIDATOR" = 1 ]; then
  # A validator judges at the full threshold, signs with the identity its candidacy named, and seals from the heights
  # the running validators use. Each check below is a way in which a node would start and stay silent, or be refused.
  mode_of() { stat -c %a "$1" 2>/dev/null || stat -f %Lp "$1" 2>/dev/null; }
  CEILING=""; FK="$KEYS/falcon-512.key"; SK="$KEYS/slh-dsa-sha2-128s.key"
  [ -s "$DATA/key" ] || die "$DATA/key is missing: a validator starts on the data directory its candidacy was made with (--data-path)"
  for k in "$FK" "$SK" "$DATA/key"; do
    [ -s "$k" ] || die "$k is missing; run ../validator/validator-keys.sh first, or pass --keys-dir"
    case "$(mode_of "$k")" in 600|400) ;; *) die "$k must be readable by its owner only. Run: chmod 600 '$k'" ;; esac
  done
  case "$FK$SK$DATA" in *[[:space:]]*) die "the key and data paths must not contain spaces" ;; esac
  # the validators' values replace the reader's (their own seal cap), and add the heights from which they emit
  while IFS= read -r l; do [ -n "$l" ] || continue; name="${l%%=*}="; keep=""; for o in $OPTS; do case "$o" in "$name"*) ;; *) keep="$keep$o " ;; esac; done; OPTS="$keep$l "; done < "$HERE/validator-options.txt"
  OPTS="$OPTS-Daere.falcon.key=$FK -Daere.pq.hybrid.key.slh-dsa-sha2-128s=$SK "
fi
# Besu keeps one trie log per block for ever under --sync-mode=FULL, although the node serves the state of the last 512 blocks only. This
# property of the node (patch 0015; not a rule of the network) lets it delete the older ones as it goes.
# It stays OFF while this data directory is on its FIRST sync from block 0. With it on, the node queues one pruning task for every block
# it imports, on a thread pool without a bound; an operator measured a first sync fall from about 1,100 blocks a second to 21
# (2027-01-02). The empty file below marks a first sync: a data directory without a database gets it, --first-sync writes it, and a
# --trim-trie-logs that removed something deletes it.
MARK="$DATA/aere-first-sync"
FIRST_NOW=0
if [ "$TRIM" = 0 ]; then
  if [ "$FIRST" = 1 ] || [ -e "$MARK" ] || [ ! -d "$DATA/database" ]; then FIRST_NOW=1; fi
fi
if [ "$FIRST_NOW" = 0 ]; then
  OPTS="$OPTS-Daere.trieLog.limitUnderFull=true "
else
  echo "FIRST SYNC: the trie log limit is OFF for this data directory (mark: $MARK). When the node has reached the head: stop it, run this script once with --trim-trie-logs, start it again. See README.md, \"Disk\"."
fi
[ -n "$CEILING" ] && OPTS="$OPTS-Daere.pq.anchor.minSealsCeiling=$CEILING"
export BESU_OPTS="-Xmx${AERE_TESTNET_HEAP:-1500m} $OPTS"
BOOT="$(paste -sd, "$HERE/bootnodes.txt")"
mkdir -p "$DATA"
if [ "$FIRST_NOW" = 1 ] && [ "$DRY" = 0 ]; then : > "$MARK"; fi
# the same two addresses as static peers: the node redials them after a restart, whatever discovery does
sed -e 's/.*/"&"/' "$HERE/bootnodes.txt" | paste -sd, | sed -e 's/^/[/' -e 's/$/]/' > "$DATA/static-nodes.json"

CMD=("$BESU" --genesis-file="$HERE/genesis.json" --data-path="$DATA" --network-id=28001
  --sync-mode=FULL --data-storage-format=BONSAI --sync-min-peers=1
  --bootnodes="$BOOT" --static-nodes-file="$DATA/static-nodes.json" --p2p-port="$P2P"
  --rpc-http-enabled --rpc-http-host=127.0.0.1 --rpc-http-port="$RPC" --rpc-http-api=ETH,NET,WEB3,QBFT
  --min-gas-price=0)
if [ "$TRIM" = 1 ]; then
  [ -d "$DATA/database" ] || die "$DATA has no database: nothing to trim"
  CMD+=(storage x-trie-log prune)
  if [ "$DRY" = 0 ] && (exec 3<>"/dev/tcp/127.0.0.1/$RPC") 2>/dev/null; then die "something answers on port $RPC: stop the node first"; fi
fi
echo "chain 28001, $([ "$VALIDATOR" = 1 ] && echo "VALIDATOR with the keys in $KEYS" || echo "following, no key"), data $DATA, rpc http://127.0.0.1:$RPC, seal threshold $([ -n "$CEILING" ] && echo "lowered to $CEILING for the first sync" || echo "the network's own")"
if [ "$DRY" = 1 ]; then printf '%s\n' "$BESU_OPTS" | tr ' ' '\n'; printf '%s\n' "${CMD[@]}"; exit 0; fi
if [ "$TRIM" = 1 ]; then
  # The tool prints "Prune ran successfully" only when it removed something. A data directory trimmed at the head is no longer on its
  # first sync: the mark goes, and the next start sets the trie log limit.
  OUT="$(mktemp)"
  set +e
  "${CMD[@]}" 2>&1 | tee "$OUT"
  RC=${PIPESTATUS[0]}
  set -e
  if [ "$RC" = 0 ] && grep -q "Prune ran successfully" "$OUT" && [ -e "$MARK" ]; then
    rm -f "$MARK"
    echo "The first sync is over for this data directory: from the next start the node deletes old trie logs as it goes."
  fi
  rm -f "$OUT"
  exit "$RC"
fi
exec "${CMD[@]}"

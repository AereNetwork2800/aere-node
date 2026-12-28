#!/usr/bin/env bash
#
# run-testnet-node.sh - follow the Aere Network public testnet (chain 28001) from block 0 with the node this
#                       repository builds, the same binary that follows chain 2800.
#
# It holds no key and signs nothing. It checks the genesis, the registries and the options against SHA256SUMS,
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
#   --dry-run            Verify the files and print the command, then stop.
#   -h | --help          Print this help and exit.
#
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DATA="$HERE/testnet-data"; BESU=""; BUILD="$HERE/../.besu-build"; P2P=30303; RPC=8545; CEILING=1; DRY=0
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
    --dry-run) DRY=1; shift ;;
    -h|--help) awk 'NR>=2 && /^#/{sub(/^# ?/,"");print;next} NR>=2{exit}' "${BASH_SOURCE[0]}"; exit 0 ;;
    *) die "unknown option: $1 (try --help)" ;;
  esac
done
for v in "$P2P" "$RPC"; do case "$v" in ''|*[!0-9]*) die "a port must be a number: '$v'" ;; esac; done

# 1. the files are the published ones
( cd "$HERE" && sha256sum -c --quiet SHA256SUMS ) || die "a file does not match SHA256SUMS; refusing to run"
[ "$(grep -c . "$HERE/SHA256SUMS")" -ge 9 ] || die "SHA256SUMS lists too few files; refusing to run"
echo "files: $(grep -c . "$HERE/SHA256SUMS") verified against SHA256SUMS"

# 2. the node (../run-node.sh rebuilds only when the patch series of this repository changed since the last build)
if [ -z "$BESU" ]; then
  [ "$DRY" = 1 ] || bash "$HERE/../run-node.sh" --no-start --build-dir "$BUILD"
  BESU="$BUILD/build/install/besu/bin/besu"
fi
[ "$DRY" = 1 ] || [ -x "$BESU" ] || die "no built node found (${BESU:-none}); pass --besu <path to bin/besu>"

# 3. the options of the running network, with the paths of this directory
OPTS="$(sed -e "s#@GENESIS@#$HERE/genesis.json#g" -e "s#@REGISTRIES@#$HERE/registries#g" "$HERE/options.txt" | tr '\n' ' ')"
[ -n "$CEILING" ] && OPTS="$OPTS-Daere.pq.anchor.minSealsCeiling=$CEILING"
export BESU_OPTS="-Xmx${AERE_TESTNET_HEAP:-1500m} $OPTS"
BOOT="$(paste -sd, "$HERE/bootnodes.txt")"
mkdir -p "$DATA"
# the same two addresses as static peers: the node redials them after a restart, whatever discovery does
sed -e 's/.*/"&"/' "$HERE/bootnodes.txt" | paste -sd, | sed -e 's/^/[/' -e 's/$/]/' > "$DATA/static-nodes.json"

CMD=("$BESU" --genesis-file="$HERE/genesis.json" --data-path="$DATA" --network-id=28001
  --sync-mode=FULL --data-storage-format=BONSAI --sync-min-peers=1
  --bootnodes="$BOOT" --static-nodes-file="$DATA/static-nodes.json" --p2p-port="$P2P"
  --rpc-http-enabled --rpc-http-host=127.0.0.1 --rpc-http-port="$RPC" --rpc-http-api=ETH,NET,WEB3,QBFT
  --min-gas-price=0)
echo "chain 28001, data $DATA, rpc http://127.0.0.1:$RPC, seal threshold $([ -n "$CEILING" ] && echo "lowered to $CEILING for the first sync" || echo "the network's own")"
if [ "$DRY" = 1 ]; then printf '%s\n' "$BESU_OPTS" | tr ' ' '\n'; printf '%s\n' "${CMD[@]}"; exit 0; fi
exec "${CMD[@]}"

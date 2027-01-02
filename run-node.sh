#!/usr/bin/env bash
#
# run-node.sh - one command to build the Aere Network (chain 2800) fork and follow the chain
#               from block 0: verify -> patch -> build -> sync -> validate the post-quantum anchor.
#
# This script is deterministic and idempotent. It checks its preconditions loudly, verifies the
# genesis and the registries by sha256 and refuses to run on a mismatch, fetches upstream Besu at
# the exact named commit, applies the Aere patches in order, builds the node, and starts it syncing
# chain 2800 from genesis with the registry and anchor configuration a following node needs.
#
# It holds no key and signs nothing. It configures a node that VALIDATES the chain, including the
# post-quantum certificate anchor, but does not PRODUCE seals; producing seals needs a validator
# Falcon key, which is not in this repository and is not required to follow the chain.
#
# Re-running it does not rebuild what is already built or re-apply patches already applied.
#
# Usage:
#   ./run-node.sh [options]     (the published bootnode is used unless --bootnode is given)
#
# Options:
#   --bootnode <enode>   Override the published bootnodes with your own peer for discovery.
#   --data-path <dir>    Node data directory. Default: ./aere-data next to this script.
#   --build-dir <dir>    Where upstream Besu is cloned and built. Default: ./.besu-build next to this script.
#   --p2p-port <n>       P2P (TCP+UDP) port. Default: 30303.
#   --rpc-port <n>       JSON-RPC HTTP port. Default: 8545.
#   --sync-min-peers <n> Minimum peers before full sync starts. Default: Besu's default (5). Lower it
#                        (e.g. 1) on a young network where few public peers are reachable.
#   --rebuild            Force a rebuild even if a built node is already present.
#   --new-validator      Also apply patch 0016, for a node admitted as a validator (testnet/README.md, section 3).
#   --trim-trie-logs     With the node STOPPED: delete the trie logs older than the last 512 blocks, then stop. Needed once, on a
#                        data directory synced before this option existed (RUN-A-NODE.md, "Trie logs").
#   --first-sync         For a node still on its FIRST sync from block 0: leave the trie log limit off until the node is at the
#                        head (RUN-A-NODE.md, "Trie logs"). A data directory without a database gets this by itself; pass it
#                        once to a node that began its first sync with an older revision. --trim-trie-logs ends it.
#   --no-start           Do everything up to and including the build, then stop. Does not start the node.
#   -h | --help          Print this help and exit.
#
# Bootnode: this repository publishes one (RUN-A-NODE.md, bootnodes section): a public read host that is
# not in the validator set, used by default unless --bootnode is given (validator addresses are
# deliberately not printed). If it is unreachable, request a current enode by mail (office@aere.network,
# subject "bootnode") and pass it with --bootnode. Everything except peer discovery works without one.
# (Corrected 2026-10-27: until this date this comment said no public bootnode is published here; one has
# been since 2026-08-25.)
#
set -euo pipefail

# --- constants ---------------------------------------------------------------------------------
BESU_UPSTREAM_URL="https://github.com/hyperledger/besu.git"
BASE_COMMIT="d2032017bb3b8cb215a97303980a1e4a643f7180"   # Besu develop line after 26.4.0; see anchor/BASE.txt
GENESIS_SHA256="e5038e6a1437bd85fa51294609edf2126a997f14f4fa7a65a0d39bd0aa24d2e5"   # fleet genesis since 2026-09-10 (third config.pqRegistryHash entry at 18,082,816); 361709dc... before
NETWORK_ID=2800
# The version the node reports, and that goes into its file names. Without it Besu takes the month in which its sources were cloned, so a
# build made in another month could never give the published digest (found 2027-01-01). It names the last patch of the series below. It must
# never go down: Besu refuses to start on a data directory last used by a higher version, and any year.month of its own is lower than this.
NODE_VERSION="2027.1.0-aere.0015"
# Patches applied in this order. 0002 (testnet precompiles) is deliberately NOT applied on mainnet.
PATCHES=(
  "0001-aere-pqc-precompiles-mainnet.patch"
  "0003-aere-pq-anchor.patch"
  "0004-aere-basefee-floor.patch"
  "0005-aere-eip2935-futureeips.patch"
  "0006-aere-pq-transactions.patch"
  "0007-aere-pq-finality.patch"
  "0008-aere-pq-aip22.patch"
  "0009-aere-pq-seal-judge-snap-cap.patch"
  "0010-aere-pq-round-bound-commit-seal.patch"
  "0011-aere-pq-decided-consensus-and-hardening.patch"
  "0012-aere-pq-decided-restart-recovery.patch"
  "0013-aere-pq-fleet-2m-upstream-fixes.patch"
  "0014-aere-pq-fleet-2o-upstream-fixes.patch"
  "0015-aere-pq-fleet-2r-rekey-and-upstream-fixes.patch"
)
# Applied after the others with --new-validator, and only then: the patches a validator admitted after the network's v3 key
# height needs to start with its own keys. A node that follows the chain does not need them.
NEW_VALIDATOR_PATCHES=(
  "0016-aere-pq-validator-admitted-after-key-height.patch"
)

# --- locate self -------------------------------------------------------------------------------
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# --- defaults ----------------------------------------------------------------------------------
BOOTNODE=""
DATA_PATH="$SCRIPT_DIR/aere-data"
BUILD_DIR="$SCRIPT_DIR/.besu-build"
P2P_PORT=30303
RPC_PORT=8545
REBUILD=0
NO_START=0
FIRST_SYNC=0
SYNC_MIN_PEERS=""   # empty = Besu default (5); lower it on a young network with few reachable peers

# --- helpers -----------------------------------------------------------------------------------
say()  { printf '\n\033[1;36m==> %s\033[0m\n' "$*"; }
ok()   { printf '    \033[1;32mOK\033[0m  %s\n' "$*"; }
die()  { printf '\n\033[1;31mFATAL: %s\033[0m\n' "$*" >&2; exit 1; }
note() { printf '    %s\n' "$*"; }

usage() { awk 'NR>=2 && /^#/{sub(/^# ?/,"");print;next} NR>=2{exit}' "${BASH_SOURCE[0]}"; exit 0; }

sha256_of() {  # portable: prefer sha256sum, fall back to shasum
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1
  elif command -v shasum   >/dev/null 2>&1; then shasum -a 256 "$1" | cut -d' ' -f1
  else die "no sha256sum or shasum on PATH; cannot verify file integrity"; fi
}

# --- parse args --------------------------------------------------------------------------------
while [ $# -gt 0 ]; do
  case "$1" in
    --bootnode)  BOOTNODE="${2:-}"; shift 2 ;;
    --data-path) DATA_PATH="${2:-}"; shift 2 ;;
    --build-dir) BUILD_DIR="${2:-}"; shift 2 ;;
    --p2p-port)  P2P_PORT="${2:-}"; shift 2 ;;
    --rpc-port)  RPC_PORT="${2:-}"; shift 2 ;;
    --sync-min-peers) SYNC_MIN_PEERS="${2:-}"; shift 2 ;;
    --rebuild)   REBUILD=1; shift ;;
    --no-start)  NO_START=1; shift ;;
    --trim-trie-logs) TRIM=1; shift ;;
    --first-sync) FIRST_SYNC=1; shift ;;
    --new-validator) PATCHES+=("${NEW_VALIDATOR_PATCHES[@]}"); shift ;;
    -h|--help)   usage ;;
    *) die "unknown argument: $1 (try --help)" ;;
  esac
done

say "Aere Network chain 2800 node setup"
note "bundle:     $SCRIPT_DIR"
note "build dir:  $BUILD_DIR"
note "data path:  $DATA_PATH"

# --- 1. preconditions --------------------------------------------------------------------------
say "1/6  Checking preconditions"

command -v git >/dev/null 2>&1 || die "git not found on PATH"
ok "git: $(git --version | awk '{print $3}')"

command -v java >/dev/null 2>&1 || die "java not found on PATH; JDK 21 is required"
JAVA_VER_LINE="$(java -version 2>&1 | head -1)"
JAVA_MAJOR="$(printf '%s' "$JAVA_VER_LINE" | sed -E 's/.*version "([0-9]+).*/\1/')"
[ "$JAVA_MAJOR" = "21" ] || die "JDK 21 is required, found: $JAVA_VER_LINE"
ok "java: $JAVA_VER_LINE"

# Disk: a full sync from genesis to the live tip stores tens of GB (headers are ~95% of it),
# plus a few GB for the build. Warn (do not hard-fail) below ~40 GB free on the build filesystem.
FREE_KB="$(df -Pk "$SCRIPT_DIR" | awk 'NR==2{print $4}')"
FREE_GB=$(( FREE_KB / 1024 / 1024 ))
if [ "$FREE_GB" -lt 40 ]; then
  note "WARNING: only ${FREE_GB} GB free here. A full from-genesis sync needs tens of GB; the run may fill the disk."
else
  ok "disk: ${FREE_GB} GB free"
fi

# --- 2. verify genesis -------------------------------------------------------------------------
say "2/6  Verifying genesis.json"
[ -f "$SCRIPT_DIR/genesis.json" ] || die "genesis.json missing from bundle"
GOT="$(sha256_of "$SCRIPT_DIR/genesis.json")"
[ "$GOT" = "$GENESIS_SHA256" ] || die "genesis.json sha256 mismatch
  expected $GENESIS_SHA256
  got      $GOT
This is not the chain-2800 genesis (a CRLF checkout will also fail here). Refusing to run."
ok "genesis.json sha256 $GOT"

# --- 3. verify registries ----------------------------------------------------------------------
say "3/6  Verifying Falcon validator registries"
REG_DIR="$SCRIPT_DIR/registries"
[ -d "$REG_DIR" ] || die "registries/ directory missing. A node cannot validate the anchor past block 13,014,000 without it."
for f in manifest-13014000.json manifest-13600000.json registru-2800-v2-13600000.properties; do
  [ -f "$REG_DIR/$f" ] || die "registries/$f missing"
done
if [ -f "$REG_DIR/SHA256SUMS" ]; then
  ( cd "$REG_DIR" && \
    if command -v sha256sum >/dev/null 2>&1; then sha256sum -c SHA256SUMS >/dev/null
    else shasum -a 256 -c SHA256SUMS >/dev/null; fi ) \
    || die "registries failed their SHA256SUMS check. Refusing to run with tampered registries."
  ok "registries verified against SHA256SUMS ($(grep -c . "$REG_DIR/SHA256SUMS") files, see registries/README.md)"
else
  note "WARNING: registries/SHA256SUMS not found; skipping registry integrity check"
fi

# --- 4. fetch upstream Besu at the named base + apply patches -----------------------------------
say "4/6  Fetching upstream Besu at $BASE_COMMIT and applying Aere patches"
# sanity: the short base in anchor/BASE.txt must be a prefix of BASE_COMMIT
if [ -f "$SCRIPT_DIR/anchor/BASE.txt" ]; then
  SHORT="$(grep -oE 'd[0-9a-f]{6,}' "$SCRIPT_DIR/anchor/BASE.txt" | head -1 || true)"
  case "$BASE_COMMIT" in "$SHORT"*) : ;; *) [ -z "$SHORT" ] || die "BASE_COMMIT does not match anchor/BASE.txt ($SHORT)";; esac
fi

if [ ! -d "$BUILD_DIR/.git" ]; then
  note "cloning upstream Besu (blob:none partial clone; this fetches ~the working tree, not full history)"
  git clone --filter=blob:none "$BESU_UPSTREAM_URL" "$BUILD_DIR"
  git -C "$BUILD_DIR" checkout "$BASE_COMMIT"
else
  ok "upstream Besu clone already present"
fi

HEAD_NOW="$(git -C "$BUILD_DIR" rev-parse HEAD)"
[ "$HEAD_NOW" = "$BASE_COMMIT" ] || die "Besu build dir is not at the named base commit
  expected $BASE_COMMIT
  got      $HEAD_NOW
Delete $BUILD_DIR and re-run to get a pristine base."
ok "at base commit $BASE_COMMIT"

# The series is applied once, as a whole. A patch changes files that later patches change again, so on a tree that
# carries all of them "is this patch applied?" cannot be asked patch by patch. (Corrected 2026-12-28: until that date
# this script asked it that way, and a second run stopped here with "patch does not apply cleanly on this base".) The
# question is asked of the sources as a whole: the git tree on disk is compared with the tree that the named base plus
# the series gives, computed from the patch files each time.
PATCHSET="$(for p in "${PATCHES[@]}"; do
  [ -f "$SCRIPT_DIR/patches/$p" ] || die "patch not found: $SCRIPT_DIR/patches/$p"
  printf '%s %s\n' "$(sha256_of "$SCRIPT_DIR/patches/$p")" "$p"
done)"
GIT_STATE="$(git -C "$BUILD_DIR" rev-parse --absolute-git-dir)"
RECORD="$GIT_STATE/aere-series"      # the series this script last applied here, or "incomplete"
RECORD_TREE="$GIT_STATE/aere-tree"   # the git tree of the sources that came out of it

on_copy() { GIT_INDEX_FILE="$GIT_STATE/aere-index" git -C "$BUILD_DIR" "$@"; }  # the clone's own index is not touched
tree_now() {      # the sources as they are on disk
  cp "$GIT_STATE/index" "$GIT_STATE/aere-index"
  on_copy add -A -- . ':(exclude,top).aere-patchset'
  on_copy write-tree
}
tree_wanted() {   # the named base plus the series
  local p
  on_copy read-tree "$BASE_COMMIT"
  for p in "${PATCHES[@]}"; do on_copy apply --cached --whitespace=nowarn "$SCRIPT_DIR/patches/$p" || return 1; done
  on_copy write-tree
}

WANTED="$(tree_wanted)" || die "the patches in $SCRIPT_DIR/patches do not apply on the named base; pull the repository again"
NOW="$(tree_now)"
LAST="$(cat "$RECORD" 2>/dev/null || cat "$BUILD_DIR/.aere-patchset" 2>/dev/null || true)"
if [ "$NOW" = "$WANTED" ]; then
  ok "already applied: the ${#PATCHES[@]} patches of this series, sources unchanged"
else
  if [ "$NOW" != "$(git -C "$BUILD_DIR" rev-parse "$BASE_COMMIT^{tree}")" ]; then
    # neither the base nor this series. Only a tree this script patched, and nobody changed since, goes back to the base.
    CHANGED="the sources in $BUILD_DIR were changed after the patches were applied.
To go back to the published sources, delete $BUILD_DIR and re-run."
    [ -n "$LAST" ] || die "the sources in $BUILD_DIR are neither the named base nor the base with these patches.
If you changed nothing there, an earlier run was interrupted: delete $BUILD_DIR and re-run."
    [ "$LAST" != "$PATCHSET" ] || die "$CHANGED"
    if [ "$LAST" != incomplete ] && [ -f "$RECORD_TREE" ]; then [ "$NOW" = "$(cat "$RECORD_TREE")" ] || die "$CHANGED"; fi
    note "the sources carry another patch series, or an interrupted one: going back to the base and applying this one"
    note "(the sources of before stay readable in this clone as git tree $NOW)"
    git -C "$BUILD_DIR" reset -q --hard "$BASE_COMMIT"
    git -C "$BUILD_DIR" clean -fdq   # the build output is ignored by git and stays
  fi
  printf 'incomplete\n' > "$RECORD"
  for p in "${PATCHES[@]}"; do
    git -C "$BUILD_DIR" apply "$SCRIPT_DIR/patches/$p" || die "patch does not apply: $p. Delete $BUILD_DIR and re-run."
    ok "applied: $p"
  done
  [ "$(tree_now)" = "$WANTED" ] || die "the patched sources are not the ones this series gives. Delete $BUILD_DIR and re-run."
fi
printf '%s\n' "$WANTED" > "$RECORD_TREE"
printf '%s\n' "$PATCHSET" > "$RECORD"

# --- 5. build ----------------------------------------------------------------------------------
say "5/6  Building the node (gradlew installDist)"
BESU_BIN="$BUILD_DIR/build/install/besu/bin/besu"
# A binary built from an older patch set must not be reused: a node built from 0001-0007 follows the chain up to block
# 20,836,227 and refuses block 20,836,228 (AIP-22 stage 3). The patch set is fingerprinted and a change forces a rebuild.
BUILT_FROM="$(cat "$BUILD_DIR/.aere-patchset" 2>/dev/null || true)"
if [ -x "$BESU_BIN" ] && [ "$REBUILD" -eq 0 ] && [ "$BUILT_FROM" = "$PATCHSET" ]; then
  ok "built node already present, from this exact patch set: $BESU_BIN  (use --rebuild to force)"
else
  [ -x "$BESU_BIN" ] && [ "$BUILT_FROM" != "$PATCHSET" ] && note "the existing build is from another patch set; rebuilding"
  note "this compiles Besu from source and can take many minutes on the first run"
  ( cd "$BUILD_DIR" && ./gradlew --no-daemon "-Pversion=$NODE_VERSION" installDist -x spotlessJavaCheck -x test )
  [ -x "$BESU_BIN" ] || die "build finished but $BESU_BIN is missing"
  printf '%s\n' "$PATCHSET" > "$BUILD_DIR/.aere-patchset"
  ok "built: $BESU_BIN"
fi

if [ "$NO_START" -eq 1 ]; then
  say "Stopping before start (--no-start). The node is built at:"
  note "$BESU_BIN"
  exit 0
fi

# --- 6. start ----------------------------------------------------------------------------------
say "6/6  Starting the node"
if [ -z "$BOOTNODE" ]; then
  # The published bootnode (RUN-A-NODE.md, bootnodes section): a public read host, not in the validator
  # set. A second address was published from 2026-08-25 to 2026-09-11 and withdrawn. --bootnode overrides it.
  BOOTNODE="enode://7e8ff740b79bf28a6d7e46ea8d2317cea4a223e7af60be36e91e13dc7051f4cb29077631452e699a5e18e640a94fd6e370e9e51dd91ecba1f2ba9666e07ff01b@37.27.216.110:30303"
  say "     no --bootnode given; using the published bootnode from RUN-A-NODE.md"
fi

mkdir -p "$DATA_PATH"

# BESU_OPTS: chain 2800's post-quantum configuration for a FOLLOWER.
#
# WHAT THE BLOCK BELOW IS (corrected 2026-10-20: until then this comment said a follower omits the
# attach, validatorCount and forkBlock properties, while the block, derived since 2026-09-06 from the
# live archive node, carries them). The block is the archive node's own configuration, minus keys,
# regenerated by tooling and never written by hand. A few of its properties act only when a node
# PRODUCES seals, and are inert on a follower: aere.falcon.attachBlock, attachInterval,
# minAttachFutureMargin and validatorCount, aere.falcon.forkBlock (a per-block Falcon rule the shipped
# code retires at the anchor block), and aere.pq.anchor.maxSeals, a cap on what a PROPOSER writes:
# the value below is the archive node's own (9), the validators run 10, and a follower never proposes.
# A VALIDATOR additionally passes its two key files (aere.falcon.key and
# aere.pq.hybrid.key.slh-dsa-sha2-128s, generated on the operator's machine by
# validator/validator-keys.sh), the four emission heights (aere.pq.hybrid.attachBlock and the
# proposal, prepare and round-change attach heights), the validators' seal cap, and does NOT set the
# seal-threshold ceiling below: validator/README.md, section 7b. What the IMPORT (validation) path
# reads, verified against anchor/ source:
#   - registries: aere.falcon.manifest is the head registry; it loads only WITH
#     aere.falcon.anchor.address (the manifest source is pending until that on-chain anchor is
#     observed), so anchor.address / anchor.block are import-relevant here, not attach knobs.
#     aere.falcon.registry.history carries every earlier registry the chain was signed against.
#   - anchor validation: aere.pq.anchorBlock / anchorInterval / anchorMinSeals / anchor.maxSeals / chainId.
#   - the 1 Gwei base-fee floor active from block 10,141,734: aere.basefee.floor.forkBlock / value.
# A node syncing from block 0 starts into the GENESIS validator set, which is small (N=3). The
# startup threshold guard (PqAnchorThresholdGuard) refuses an effective seal threshold above N - f of
# that set (AERE-PQC-THRESHOLD-01; 3 at N=3) and, from the AIP-22 stage R height, one above its QBFT
# quorum (AERE-PQC-THRESHOLD-02; 2 at N=3); a threshold at or above the quorum below that height only
# gets a WARN. The schedule reaches K=6 (block 14,961,456) and K=7 (block 20,715,632), above both
# bounds at N=3, so a from-genesis node refuses to start without the line below. The emergency ceiling
# lowers the EFFECTIVE threshold to 1, a value below both bounds, WITHOUT editing the published
# schedule, exactly as that guard's own message instructs (--Xaere-pq-anchor-min-seals-max).
# It weakens one check of this follower (SPEC.md section 6.4): against an adversary holding every
# classical validator key and no post-quantum key the follower kept the rewrite bound of a validator
# below block 24,148,752, and from that block (AIP-22 stage R) its bound is 33 blocks where a
# validator's is 32; but ONE leaked or misused validator post-quantum key makes this follower's
# rewrite depth unbounded, where a validator at K=7 needs seven such keys. What is not weakened: every
# anchor must still carry a valid validator Falcon seal that verifies against the registry, and its
# digest must still bind the certificate under the block hash. Real anchor blocks carry at least one
# valid seal (as few as one or two on some anchors from block 13,014,000 until the emergency ceiling was
# lifted on 2026-08-14: 83 of the 625 anchors of the warm-up and later ones such as block 13,283,120, while
# most anchors of that period carry three or more; three or more after that, at least seven per scheme
# since block 20,715,632), so all of history imports at this floor of one. (Corrected 2026-10-27: until this date this comment said the
# guard refuses a threshold at or above the quorum, gave 1 as quorum(3) - 1, said the ceiling does not
# weaken what a follower checks and that real anchor blocks carry far more than one seal; RUN-A-NODE.md
# and SPEC.md were corrected on 2026-10-26. A second correction the same day added that most anchors
# before 2026-08-14 carry three or more seals, where the first said one or two.) An empty
# AERE_ANCHOR_MIN_SEALS_CEILING keeps the default
# of 1 below. With the ceiling set the node
# shouts one ERROR per imported block by design (AERE-PQC-EMG-CEILING-01; one per anchor before patch 0008, measured
# 2026-10-01); RUN-A-NODE.md says what that is, how to run without it once synced, and
# what a real refusal looks like instead. A validator, which starts into the full set and
# proposes, does not set this.
ANCHOR_MIN_SEALS_CEILING="${AERE_ANCHOR_MIN_SEALS_CEILING:-1}"
REG="$REG_DIR"
# >>> OPTIUNI DERIVATE DIN LANTUL VIU (aduce-optiunile-urmaritorului.sh) - nu se scriu de mana
export BESU_OPTS="\
-Daere.basefee.floor.forkBlock=10141734 \
-Daere.basefee.floor.value=1000000000 \
-Daere.d412.hev=25080000 \
-Daere.falcon.anchor.address=0xC01Bb2843EFAF92D8389F14aC1dD26dbeAf9144C \
-Daere.falcon.anchor.block=13889290 \
-Daere.falcon.attachBlock=13889296 \
-Daere.falcon.attachInterval=32 \
-Daere.falcon.forkBlock=14050000 \
-Daere.falcon.manifest=$REG/manifest-18082816.json \
-Daere.falcon.minAttachFutureMargin=5 \
-Daere.falcon.registry.history=$REG/manifest-13014000.json,$REG/registru-2800-v2-13600000.properties \
-Daere.falcon.validatorCount=10 \
-Daere.j2cm.forkBlock=29200000 \
-Daere.pq.anchorBlock=13014000 \
-Daere.pq.anchorInterval=32 \
-Daere.pq.anchorIntervalSchedule=17225968:128,20746736:32 \
-Daere.pq.anchor.maxSeals=9 \
-Daere.pq.anchorMinSeals=13014000:0,13034000:3,14961456:6,17102384:0,17102416:6,20715632:7 \
-Daere.pq.anchorV2Block=17047600 \
-Daere.pq.chainId=2800 \
-Daere.pq.commitPq.forkBlock=17250000 \
-Daere.pq.commitRoundBlock=24148752 \
-Daere.pq.ecdsaFreeBlock=31992200 \
-Daere.pq.finalityBlock=24300000 \
-Daere.pq.headerBlock=25080000 \
-Daere.pq.hybridRegistry=$REG/hibrid-10.properties \
-Daere.pq.identityBlock=20836228 \
-Daere.pq.preparePq.forkBlock=17700000 \
-Daere.pq.proposalPq.forkBlock=17400000 \
-Daere.pq.registryV3.hashes=20836228:0x5c6f09a44f1b6cc0e2264c9beaf4496e5fdd5bf8ee0dc6571fb5616c80a2e900,28495000:0x10b980594942c0a033dd9f4a89df579c15d381682e03722ec00f46aceda30ec5 \
-Daere.pq.registryV3.keysFrom=20836228 \
-Daere.pq.registryV3=$REG/epoca-v3-2800-20836228.json,$REG/epoca-v3-2800-28495000.json \
-Daere.pq.roundChangePq.forkBlock=17550000 \
-Daere.pq.schemeSchedule=17047568:falcon-512+slh-dsa-sha2-128s,20746736:falcon-512/32+slh-dsa-sha2-128s/128 \
-Daere.pqtx.forkBlock=19900000 \
-Daere.pq.anchor.minSealsCeiling=$ANCHOR_MIN_SEALS_CEILING"
# <<< OPTIUNI DERIVATE
# Besu keeps one trie log per block for ever under --sync-mode=FULL, although the node serves the state of the last 512 blocks only. This
# property of the node (patch 0015; not a rule of the chain) lets it delete the older ones as it goes. An archive node must not set it.
# It stays OFF while this data directory is on its FIRST sync from block 0. With it on, the node queues one pruning task for every block
# it imports, on a thread pool without a bound; an operator measured a first sync fall from about 1,100 blocks a second to 21
# (2027-01-02). The empty file below marks a first sync: a data directory without a database gets it, --first-sync writes it, and a
# --trim-trie-logs that removed something deletes it.
FIRST_SYNC_MARK="$DATA_PATH/aere-first-sync"
if [ "${TRIM:-0}" != 1 ]; then
  if [ "$FIRST_SYNC" = 1 ] || { [ ! -d "$DATA_PATH/database" ] && [ ! -e "$FIRST_SYNC_MARK" ]; }; then : > "$FIRST_SYNC_MARK"; fi
fi
if [ "${TRIM:-0}" = 1 ] || [ ! -e "$FIRST_SYNC_MARK" ]; then
  export BESU_OPTS="$BESU_OPTS -Daere.trieLog.limitUnderFull=true"
else
  note "FIRST SYNC: the trie log limit is OFF for this data directory (mark: $FIRST_SYNC_MARK)."
  note "When eth_blockNumber has reached the head of the chain: stop the node, run this script once with --trim-trie-logs,"
  note "and start it again. From then on the node deletes old trie logs as it goes. See RUN-A-NODE.md, \"Trie logs\"."
fi

note "BESU_OPTS (follower subset):"
printf '%s\n' "$BESU_OPTS" | tr ' ' '\n' | sed 's/^/      /'
note ""
note "bootnode:  $BOOTNODE"
note "data path: $DATA_PATH"
note "rpc:       http://127.0.0.1:$RPC_PORT   (eth_blockNumber to watch height)"
note ""
note "Starting FULL sync from block 0. This verifies history rather than trusting a peer for state."
note "Crossing block 13,014,000 (first anchor) and 13,034,000 (first enforced 3-seal threshold)"
note "without anchor rejections is the proof that the registries and patches are correct."

SYNC_MIN_PEERS_ARG=()
if [ -n "$SYNC_MIN_PEERS" ]; then
  SYNC_MIN_PEERS_ARG=(--sync-min-peers="$SYNC_MIN_PEERS")
  note "sync-min-peers: $SYNC_MIN_PEERS (Besu default is 5; lower this only on a young network with few reachable peers)"
fi

TRIM_ARGS=()
if [ "${TRIM:-0}" = 1 ]; then
  [ -d "$DATA_PATH/database" ] || die "$DATA_PATH has no database: nothing to trim"
  if (exec 3<>"/dev/tcp/127.0.0.1/$RPC_PORT") 2>/dev/null; then die "something answers on port $RPC_PORT: stop the node first"; fi
  TRIM_ARGS=(storage x-trie-log prune)
fi

NODE_CMD=("$BESU_BIN" \
  --genesis-file="$SCRIPT_DIR/genesis.json" \
  --data-path="$DATA_PATH" \
  --network-id="$NETWORK_ID" \
  --sync-mode=FULL \
  --data-storage-format=BONSAI \
  --bootnodes="$BOOTNODE" \
  --p2p-port="$P2P_PORT" \
  "${SYNC_MIN_PEERS_ARG[@]}" \
  --rpc-http-enabled --rpc-http-port="$RPC_PORT" \
  --rpc-http-api=ETH,NET,WEB3,QBFT \
  --min-gas-price=0 \
  ${TRIM_ARGS[@]+"${TRIM_ARGS[@]}"})

if [ "${TRIM:-0}" = 1 ]; then
  # The tool prints "Prune ran successfully" only when it removed something. A data directory trimmed at the head is no longer on its
  # first sync: the mark goes, and the next start sets the trie log limit.
  TRIM_OUT="$(mktemp)"
  set +e
  "${NODE_CMD[@]}" 2>&1 | tee "$TRIM_OUT"
  TRIM_RC=${PIPESTATUS[0]}
  set -e
  if [ "$TRIM_RC" = 0 ] && grep -q "Prune ran successfully" "$TRIM_OUT" && [ -e "$FIRST_SYNC_MARK" ]; then
    rm -f "$FIRST_SYNC_MARK"
    note "The first sync is over for this data directory: from the next start the node deletes old trie logs as it goes."
  fi
  rm -f "$TRIM_OUT"
  exit "$TRIM_RC"
fi
exec "${NODE_CMD[@]}"

# Run a node on the Aere Network testnet (chain 28001)

One page, for an operator who does not work with us. The testnet runs the same consensus rules as mainnet
(chain 2800) at its own heights, with coins that have no value: it is the place to try a node, and to be a
validator, before anything is at stake.

## 1. Follow the chain

You need a Linux host with git, a JDK 21, about 4 GB of free memory, 100 GB of free disk (the chain data of our own
nodes takes 31 GiB on 2026-12-31, and grows), and a clock kept by NTP.

**What it costs to keep running**, measured on our own testnet nodes on 2026-12-31:

- Disk: about 31 GiB at block 17,877,000 on 2027-01-01, and 0.23 to 0.41 GB a day at the pace of these weeks (150,000 mostly empty
  blocks a day). Measured on five of our nodes as the blob and SST files of the database directory, read at three times between
  2027-01-01 18:32 and 2027-01-02 05:54 UTC: 1,870 to 2,070 bytes a block over the whole 11.4 hours, which is 0.28 to 0.31 GB a day;
  the wider range is the two windows inside it. The write-ahead log (the `.log` files of that directory) is not in the figure: it
  grows by several kilobytes a block and is emptied from time to time (0.72, 0.93 and then 0.03 GB at those three times), so the
  size of the whole directory over a few hours mostly shows where the log is. Under load it grows faster. The sources and the build
  cache add about 3 GB.
- **First sync: the script leaves the trie log limit off until your node is at the head (corrected 2027-01-02).** Releases
  `aere-node-2027.01.01.2` and `aere-node-2027.01.02` turned the limit on at every start. At the head, where a node imports a block
  or two a second, that works: a node of ours ran so from January 1. During a first sync from block 0 it does not: the node queues
  one pruning task for every block it imports, on a thread pool that has no bound, and the tasks wait for one lock. An outside operator measured it: near block 3.35 million the node had 87,790 threads, lost its peers
  and fell from about 1,100 blocks a second to 21; without the limit the same node synced at about 1,250 blocks a second with about
  120 threads. We have read the code and it does queue one task for every block; we have not reproduced the figures ourselves yet.
  The mistake was ours: we had measured the limit on nodes at the head only. From release `aere-node-2027.01.02.2`:
  - a data directory without a database is marked as a first sync (an empty file `aere-first-sync` in it), the limit stays off, and
    the script says so at every start;
  - when the node has reached the head, stop it and run the script once with `--trim-trie-logs`. A trim that removed something
    takes the mark away; start the node as always and from then on it deletes the old trie logs as it goes;
  - if your node began its first sync with one of the two releases above and is slow or is losing its peers, stop it, update this
    repository and start it once with `--first-sync`. `ls /proc/<pid>/task | wc -l` counts the threads of the node; five nodes of
    ours at the head, without the limit, had 129 to 142 on 2027-01-02;
  - a node that was stopped for a long time imports at that speed too while it catches up. We have not measured that case. If it
    is slow or is losing its peers, stop it, start it once with `--first-sync`, and trim again when it is back at the head;
  - a node that was already at the head needs nothing.

  Until the trim the database holds one trie log for every block: about 11 GB more at 17.9 million blocks.
- **If you synced with a release older than `aere-node-2027.01.01.2`, you can win back about 11 GB.** With full synchronisation Besu keeps one trie log per block
  for ever, although the node only serves the state of the last 512 blocks. On a node synced from block 0 they took 11 GB of
  44. Stop the node, run the script once with `--trim-trie-logs` (5 seconds on a laptop with an SSD; we have not measured it on a one-core host), and start it as
  always; the space comes back on disk once the node is up. From this release the script also lets the node delete the old ones as it goes, so you do this once:

  ```bash
  ./run-testnet-node.sh --trim-trie-logs        # with your own --data-path, if you use one
  ./run-testnet-node.sh --full-threshold
  ```
  If you start the node with a command of your own, add `-Daere.trieLog.limitUnderFull=true` to `BESU_OPTS` once the node is at the
  head, not before. For the one-time trim, run
  the same `besu` line with `storage x-trie-log prune` added at the very end, in a shell that has the node's whole `BESU_OPTS`
  exported. It refuses otherwise, in two ways: an option placed after `storage` is an "Unknown option", and without the registries
  that `BESU_OPTS` carries the tool does not accept the store. `./run-testnet-node.sh --dry-run --trim-trie-logs` (with your own
  `--data-path`, if you use one) prints the options and the line, and starts nothing. You do not need `storage x-trie-log count`: it
  looks up a block header for every trie log it finds, and an outside operator stopped it after 8.5 minutes on one core, on a store
  that had never been trimmed. Blocks, receipts and the current state are not touched. Found by comparing our nodes with the figures
  an outside operator sent us; the manual form was corrected after that operator ran it.
- Traffic: one of our validators with 5 connections moves about 0.5 TB a month, both directions together; one
  with 16 connections about 1.2 TB. That is an average of 1.5 to 4 Mbit/s.
- Pruning: the node keeps recent state only, not the state at every past block. It keeps every block and
  receipt, and this kit has no setting that drops them.
- A validator needs the same machine as a follower. Every 128th block it also signs with SLH-DSA, so use a
  processor with SHA instructions (x86 SHA-NI, or the ARMv8 SHA2 extension).
- Time: the testnet has no end date. A seat is not a commitment for a term; you can leave when you like.

```bash
git clone https://git.aere.network/aere-network/aere-node && cd aere-node/testnet
./run-testnet-node.sh            # verifies the files, builds the node once, syncs from block 0
```

The build is the one of the repository root: upstream Hyperledger Besu at a named commit plus the numbered
patches in `../patches`. The first sync verifies every block of the chain, the post-quantum certificates
included, so it takes hours. Watch it on your own machine:

```bash
curl -s -H 'content-type: application/json' http://127.0.0.1:8545 \
  -d '{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}'
```

Then compare any block hash with the public endpoint, `https://testnet-rpc.aere.network`.

**One log line looks like an alarm and is not.** The first sync starts into the small genesis validator set, so
the script lowers the seal threshold a certificate must reach to 1, and the node says so with an ERROR
(`AERE-PQC-EMG-CEILING-01`) at every block. A real refusal names the block it refuses, and the height stops.

**When a validator joins, every node needs the new registry.** The validators' public keys are files in `registries/`,
one per epoch, and your node reads them only at start. Before a new validator signs, we publish the new epoch in this
repository, with the block at which it starts, and list it on https://aere.network/operator-notices. Before that block:
pull the repository, stop your node, start it again. By the rules in the code, a node without the new file refuses the first
block that carries a seal of the new validator, so its height stops there. To check that yours has it, read the line
`AERE PQ IDENTITY: ARMED` in the log at start: the list of v3 epochs must hold that block number. (Added 2027-01-01.)

**After the first sync,** stop the node, run the script once with `--trim-trie-logs` (the bullet on the first sync, above) and
start it again with `--full-threshold`. From then on it judges every
certificate at the threshold the network uses. (Until 2026-12-28 this second start stopped in `../run-node.sh` with "patch
does not apply cleanly on this base": pull the repository first. A build made from the same patches is kept.)

**Checking the blocks of the first sync.** They were accepted at the lowered threshold, so check them yourself, in one of two ways:

- Compare a hash. A block hash commits to every block before it: if your node has the same hash at one height, it has the
  same history below it. Three heights, read on 2026-12-31 from two nodes that run different client implementations:

  | Block | Hash |
  | --- | --- |
  | 176,000 | `0x0f78377e6cf7abdf2a72fc7e3b6295f8edd93b90ed68716deb78c8792b9998e2` |
  | 9,600,000 | `0xf66118a5bf086f9b0c1de1254c16bfc6f38f0075f9f520dd75f170621798f417` |
  | 17,600,000 | `0x6d6df1026d78a165e86c0fdba63c81d3a4237a174a21cf3770633aba562aee60` |

- Verify the old certificates. The public verifier (Node 20.19 or newer) reads the headers from your own node and checks
  every post-quantum seal, for the anchors that end at the height you choose. Exit code 0 means that all of them hold:

  ```bash
  mkdir verify && cd verify
  for f in verify-anchor.mjs mpt.mjs falcon512.mjs registry-v3.mjs package.json; do curl -fsSO https://aere.network/tools/$f; done
  npm install
  CHAIN_ID=28001 RPC=http://127.0.0.1:8545 MANIFESTS=https://testnet-rpc.aere.network/pq/manifests ANCHORS=100 \
    node verify-anchor.mjs 9600000
  ```

**With `--full-threshold` one more line looks like an alarm.** At each start, not at each block, the node prints an
ERROR that names `aere.falcon.testnetAllowSmallFleet=true` and ends with "This setting MUST NOT be used on mainnet". It
is expected on this testnet. At start the node checks that the post-quantum seal threshold is safe to arm on the
validator set it sees; on a small set that is not guaranteed and the node would refuse to start. `options.txt` carries
the option that lets it start, and the node says so at ERROR on purpose. If you alert on ERROR lines, exclude this
one by its text. (Added 2026-12-30, after an operator asked.)

Questions other operators asked, and a place to ask yours in public: https://github.com/AereNetwork2800/aere-node/discussions

## 2. What the files are

| File | What it is |
| --- | --- |
| `genesis.json` | The genesis of chain 28001 that the running nodes use |
| `options.txt` | The options of the running network: the heights at which each rule starts, the pins of the registries |
| `validator-options.txt` | What the running validators set on top of them, used only with `--validator` |
| `registries/` | The validators' public keys, one file per epoch |
| `bootnodes.txt` | Two public peers |
| `SHA256SUMS` | The digests the script checks before it starts |

They are read from a running node of the testnet, not written by hand. New rules arrive on the testnet first,
so pull the repository before you restart a node that has been off for a while.

## 3. Become a validator

There is no payment, no deposit and no token to buy, on either side. Write to office@aere.network with the
subject "testnet validator" and the network address of your node: its public IP address or host name, and its
peer-to-peer port, 30303 unless you changed it. (The `0x` address of a node does not tell us where it is.) Or open
a "Testnet validator application" in the public copy of this repository
(https://github.com/AereNetwork2800/aere-node/issues/new/choose): the same steps then happen in that issue, in
public. The rules for validator operators on the testnet are in
[RULES.md](RULES.md): read them before you ask. Then:

1. We send you a small public file, `admission-params.json`: the chain id, the height of the registry epoch
   that will carry your row, and your index.
2. You generate your keys on your machine, with the tools in `../validator`. Nothing private leaves it:

   ```bash
   ../validator/validator-keys.sh --params admission-params.json --data-path testnet-data
   ../validator/validator-candidacy.sh --params admission-params.json --enode-host <your address> --data-path testnet-data
   ```

3. You send back the candidacy file. It holds public keys and the signatures that prove you hold the private
   ones. We verify it and publish the new registry epoch in this repository, together with the height at which
   it starts.
4. Before that height, with your node at the head, pull the repository and restart your node as a validator.
   Go straight to `--validator`: the new epoch holds your row, and a node that finds its own row there without
   the keys of that row refuses to start (`AERE-PQC-KEY-NEXT-02`).

   ```bash
   ./run-testnet-node.sh --validator --data-path testnet-data      # keys from ~/.aere-validator/keys, or --keys-dir
   ```

   It loads your two key files and the heights from which the running validators emit post-quantum seals
   (`validator-options.txt`). It refuses to start if a key is missing or readable by others.

   Two lines in the log at start show that both keys are loaded, each with your index in the registry:
   `AERE PQC KEY-ADDR: this node holds Falcon key index N` and `AERE HIBRID: the slh-dsa-sha2-128s key of
   validator index N is not in the older registry`. The first one is marked WARN. Both are expected for a new
   validator: its row exists only in the newest epoch.
5. Tell us it is running. We check that it is connected and at the head, and only then do the current validators
   vote you in. The order matters: a validator voted in before its keys are loaded stays silent, and the network
   loses a round every time its turn comes.

If the node refuses to start and the log names a code (`AERE-PQC-...`), send us that line. It holds no secret.

You can leave whenever you like: tell us, and the same kind of vote removes your node.

Today the project runs all five testnet validators, and all ten on mainnet. That is the reason for this
page.

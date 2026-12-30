# Run a node on the Aere Network testnet (chain 28001)

One page, for an operator who does not work with us. The testnet runs the same consensus rules as mainnet
(chain 2800) at its own heights, with coins that have no value: it is the place to try a node, and to be a
validator, before anything is at stake.

## 1. Follow the chain

You need a Linux host with git, a JDK 21, about 4 GB of free memory, 60 GB of free disk (the chain data of our own
read node takes 28 GB on 2026-12-21, and grows), and a clock kept by NTP.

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

**After the first sync,** stop the node and start it again with `--full-threshold`. From then on it judges every
certificate at the threshold the network uses. (Until 2026-12-28 this second start stopped in `../run-node.sh` with "patch
does not apply cleanly on this base": pull the repository first. A build made from the same patches is kept.)

**With `--full-threshold` one more line looks like an alarm.** At each start, not at each block, the node prints an
ERROR that names `aere.falcon.testnetAllowSmallFleet=true` and ends with "This setting MUST NOT be used on mainnet". It
is expected on this testnet. At start the node checks that the post-quantum seal threshold is safe to arm on the
validator set it sees; on a small set that is not guaranteed and the node would refuse to start. `options.txt` carries
the option that lets it start, and the node says so at ERROR on purpose. If you alert on ERROR lines, exclude this
one by its text. (Added 2026-12-30, after an operator asked.)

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
subject "testnet validator" and the public address of your node, or open a "Testnet validator application"
in the public copy of this repository (https://github.com/AereNetwork2800/aere-node/issues/new/choose): the
same steps then happen in that issue, in public. Then:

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

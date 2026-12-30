# Contributing

This repository holds the node software of Aere Network, as patches over Hyperledger Besu. Bug reports, questions and patches from outside the project are welcome.

## A security problem

Do not open a public issue. Write to **security@aere.network**; [SECURITY.md](SECURITY.md) says what happens next.

## A bug or a question

Open an issue on [GitHub](https://github.com/AereNetwork2800/aere-node/issues). Say what you ran, what you expected and what you got, with the version or commit. For something seen on the network, add the chain id and the block number.

## A change

1. For anything larger than a small fix, open an issue first, so that you do not spend a week on something we cannot take.
2. Fork the repository on GitHub, make the change on a branch and open a pull request. The canonical repository is on [git.aere.network](https://git.aere.network/aere-network/aere-node); we apply accepted pull requests there, under your name as author, and GitHub follows.
3. Test it. The recipe in [README.md](README.md) fetches Besu, applies the patches and builds. A change to a patch must apply on the pinned Besu commit named there, in order, with nothing rejected. Say in the pull request which command you ran and on which commit.
4. Keep one subject per pull request, and explain why, not only what.

- **Consensus rules** (which block or message is valid) are not changed by a pull request alone. They start as a proposal, described in [aere-research/aips/CONTRIBUTING.md](https://github.com/AereNetwork2800/aere-research/blob/main/aips/CONTRIBUTING.md), because every node has to change at the same block.
- A change that comes from Besu should go to [Besu](https://github.com/besu-eth/besu) first. We take it from there.

If you used an AI tool, that is fine. You answer for what you submit: read it, run it, and be ready to explain it.

## Licence

Your contribution is published under the licence of this repository: Apache-2.0. By opening a pull request you confirm that you have the right to submit it under that licence.

## What to expect

The project is small. Every report is read. We cannot promise a date for ordinary issues; security reports have the times stated in [SECURITY.md](SECURITY.md).
